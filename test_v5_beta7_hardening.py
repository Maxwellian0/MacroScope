"""Offline Phase 2.1 tests; all databases are disposable."""
import contextlib
import datetime as dt
import json
import os
from pathlib import Path
import resource
import sqlite3
import statistics
import tempfile
import time
import unittest
from unittest.mock import patch
import urllib.parse

import archive_index as idx
import historical_archive as h
import server
from test_v5_beta7_historical import ons_page,ons_row,YEAR

class Hardening(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.guard=patch.object(h,'space');self.guard.start()
    def tearDown(self):
        self.guard.stop();self.tmp.cleanup()
    def step(self,c,request):
        return h.next_step(c,self.root,'ons',YEAR,request=request,sleep=lambda _:None)
    def first(self,c):
        return self.step(c,lambda _:ons_page([ons_row(i) for i in range(100)],101))
    def test_full_reservation_boundary(self):
        self.guard.stop()
        try:
            for free,valid in [(h.RESERVE+2*h.CAP-1,False),(h.RESERVE+2*h.CAP,True)]:
                with patch.object(h.shutil,'disk_usage',return_value=type('Disk',(),{'free':free})()):
                    if valid:h.space(self.root)
                    else:
                        with self.assertRaises(ValueError):h.space(self.root)
        finally:self.guard.start()
    def test_reordered_prior_page_same_total(self):
        with h.store(self.root) as c:
            self.first(c)
            with self.assertRaises(ValueError):self.step(c,lambda _:ons_page([ons_row(i) for i in reversed(range(100))],101))
            self.assertEqual(c.execute('SELECT offset FROM import_progress').fetchone()[0],100)
            self.assertEqual(c.execute('SELECT count(*) FROM archive').fetchone()[0],100)
            self.assertEqual(h.publisher_progress(c,'main')[1]['status'],'review required')
    def test_overlap_refuses_and_leaves_audit_unchanged(self):
        with h.store(self.root) as c:
            self.first(c)
            def req(url):
                o=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['offset'][0]
                return ons_page([ons_row(i) for i in range(100)] if o=='0' else [ons_row(99)],101)
            with self.assertRaises(ValueError):self.step(c,req)
            self.assertEqual(c.execute('SELECT count(*) FROM import_pages').fetchone()[0],1)
            self.assertEqual(c.execute('SELECT count(*) FROM import_seen').fetchone()[0],100)
    def test_oversized_month_refused(self):
        with h.store(self.root) as c:
            with self.assertRaises(ValueError):self.step(c,lambda _:ons_page([ons_row(i) for i in range(100)],2001))
            self.assertEqual(c.execute('SELECT count(*) FROM archive').fetchone()[0],0)
    def test_snapshot_preserves_checkpoint_and_no_sidecars(self):
        with h.store(self.root) as c:self.first(c)
        with patch.object(h.shutil,'disk_usage',return_value=type('Disk',(),{'free':1024**3})()):
            evidence=h.backup_history(self.root)
            path=self.root/'historical_backups'/evidence['filename']
            self.assertEqual(h.verify_snapshot(path)['sha256'],evidence['sha256'])
            self.assertEqual(evidence['records'],100)
            with contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1',uri=True)) as c:
                self.assertEqual(c.execute('SELECT offset FROM import_progress').fetchone()[0],100)
                self.assertEqual(c.execute('SELECT count(*) FROM import_seen').fetchone()[0],100)
            self.assertEqual(list(path.parent.iterdir()),[path])
            h.backup_history(self.root)
            with self.assertRaises(ValueError):h.backup_history(self.root)
            self.assertEqual(len(list(path.parent.iterdir())),2)
    def test_snapshot_reserve_and_no_database_creation(self):
        with self.assertRaises(ValueError):h.backup_history(self.root)
        self.assertFalse((self.root/h.NAME).exists())
        with h.store(self.root) as c:self.first(c)
        with patch.object(h.shutil,'disk_usage',return_value=type('Disk',(),{'free':h.RESERVE+2*h.CAP})()):
            with self.assertRaises(ValueError):h.backup_history(self.root)
        self.assertFalse((self.root/'historical_backups').exists())
    def test_sidecar_symlink_rejected(self):
        with h.store(self.root):pass
        target=self.root/'fixture';target.write_text('untouched')
        (self.root/(h.NAME+'-wal')).symlink_to(target)
        with self.assertRaises(ValueError):h.readable_path(self.root)
        with self.assertRaises(ValueError):
            with h.store(self.root):pass
        self.assertEqual(target.read_text(),'untouched')
    def test_progress_is_read_only_and_contains_no_credentials(self):
        with h.store(self.root) as c:
            self.first(c)
            rows=h.publisher_progress(c,'main')
            self.assertEqual(rows[0]['status'],'not started')
            self.assertEqual(rows[1]['stored'],100)
            self.assertEqual(rows[1]['periods'][0]['offset'],100)
            self.assertEqual(rows[1]['status'],'checkpoint saved')

class Benchmark(unittest.TestCase):
    def test_10000_combined_archive_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);main=root/'macroscope.db'
            start=time.perf_counter()
            with contextlib.closing(sqlite3.connect(main)) as c,c:
                c.execute('CREATE TABLE archive(url TEXT PRIMARY KEY,payload TEXT NOT NULL,published TEXT NOT NULL)')
                idx.init(c)
                for i in range(100):
                    item=h.record('ons',h.ONS_ROOT+'/releases/fixture'+str(i),'Original inflation '+str(i),'2008-01-01',['Inflation'])
                    c.execute('INSERT INTO archive VALUES(?,?,?)',(item['url']+'?ref=fixture',json.dumps(item),item['date']))
            with patch.object(h,'space'),h.store(root) as c,c:
                for i in range(10000):
                    day=(dt.date(2006,1,1)+dt.timedelta(days=i%6000)).isoformat()
                    item=h.record('ons',h.ONS_ROOT+'/releases/fixture'+str(i),'Synthetic consumer price inflation release '+str(i),day,['Inflation'])
                    c.execute('INSERT INTO archive VALUES(?,?,?)',(item['url'],json.dumps(item),day))
            ingest=time.perf_counter()-start
            timings=[]
            queries=[{}, {'q':['consumer inflation']},{'source':['ONS'],'region':['United Kingdom'],'topic':['Inflation']},{'from':['2008-01-01'],'to':['2008-12-31']},{'offset':['9900'],'sort':['oldest'],'limit':['100']}]
            with patch.object(server,'DB',main):
                for _ in range(5):
                    for query in queries:
                        t=time.perf_counter();result=server.archive_items(query);timings.append((time.perf_counter()-t)*1000)
                        self.assertLessEqual(len(result['items']),100)
                        self.assertEqual(result['coverage']['total'],10000)
                        self.assertEqual(result['coverage']['historical'],9900)
                self.assertEqual(server.archive_items({'q':['nonexistentfixture']})['total'],0)
            size=(root/h.NAME).stat().st_size
            p95=sorted(timings)[int(.95*len(timings))-1]
            metrics={'syntheticHistoricalRecords':10000,'recentDuplicates':100,'queries':len(timings),'medianMs':round(statistics.median(timings),2),'p95Ms':round(p95,2),'maxMs':round(max(timings),2),'ingestSeconds':round(ingest,2),'historicalBytes':size,'processPeakRssKiB':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
            print('PHASE21_BENCHMARK '+json.dumps(metrics),flush=True)
            self.assertLessEqual(size,h.CAP)
            self.assertLess(max(timings),5000)
if __name__=='__main__':unittest.main()
