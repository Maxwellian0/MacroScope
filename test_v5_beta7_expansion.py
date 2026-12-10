"""Phase 2.3 offline fixtures; no publisher or production database access."""
import contextlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import historical_archive as h
import archive_index as idx
import server
from test_v5_beta7_historical import ons_page,ons_row

YEAR=2009
INDEX=b'<a href="/newsevents/pressreleases/2009all.htm">2009</a>'
PAGE=b'<a href="monetary20090102a.htm">Monetary policy fixture</a><a href="monetary20091230a.htm">Financial markets fixture</a>'
EMPTY=b'{"took":2,"breakdown":{"total":0},"releases":null}'

class Expansion(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.guard=patch.object(h,'space')
        self.guard.start()
    def tearDown(self):
        self.guard.stop();self.tmp.cleanup()
    def fed(self,url):
        if url==h.FED_INDEX:return INDEX
        self.assertEqual(url,h.FED_ROOT+'2009all.htm')
        return PAGE
    def preview(self,source='fed',year=YEAR,request=None):
        return h.preview_collection(self.root,source,year,request=request or self.fed,sleep=lambda _:None)
    def seed(self):
        with h.store(self.root) as c,c:
            for i in range(233):
                url=h.FED_ROOT+'monetary20080102'+str(i)+'.htm'
                item=h.record('fed',url,'Synthetic 2008 monetary policy '+str(i),'2008-01-02',['Interest rates'])
                c.execute('INSERT INTO archive VALUES(?,?,?)',(url,json.dumps(item),item['date']))
            c.execute("INSERT INTO import_progress VALUES('fed',2008,12,0,NULL,1)")
        return (self.root/h.NAME).read_bytes()
    def test_null_only_valid_for_zero_total(self):
        self.assertEqual(h.parse_ons(EMPTY,2008,1,0),([],0,0))
        self.assertEqual(h.page_identity(EMPTY),h.page_identity(ons_page([],0)))
        for raw in [b'{"breakdown":{"total":1},"releases":null}',b'{"breakdown":{"total":0}}',b'{"breakdown":{"total":false},"releases":null}',b'[]',b'{"breakdown":{"total":0},"releases":{}}']:
            with self.subTest(raw=raw),self.assertRaises(ValueError):h.parse_ons(raw,2008,1,0)
        with self.assertRaises(ValueError):h.parse_ons(EMPTY,2008,1,1)
    def test_empty_preview_no_files_and_no_checkpoint(self):
        result=self.preview('ons',2008,lambda _:EMPTY)
        self.assertEqual(result['candidates'],0)
        self.assertTrue(result['emptyPublisherPage'])
        self.assertEqual(result['nextMonth'],2)
        self.assertEqual(list(self.root.iterdir()),[])
    def test_preview_preserves_233_existing_records_byte_for_byte(self):
        original=self.seed()
        result=self.preview()
        self.assertEqual(result['storedBefore'],233)
        self.assertEqual(result['newRecords'],2)
        self.assertEqual(result['storedAfter'],235)
        self.assertTrue(result['withinRowLimit'])
        self.assertEqual((self.root/h.NAME).read_bytes(),original)
        self.assertEqual(set(p.name for p in self.root.iterdir()),{h.NAME,h.NAME+'.lock'})
    def test_preview_completed_year_never_contacts_publisher(self):
        self.seed()
        result=self.preview('fed',2008,lambda _:self.fail('completed year requested network'))
        self.assertTrue(result['alreadyComplete'])
    def test_approved_manifest_and_count_preserve_existing_records(self):
        self.seed()
        preview=self.preview()
        with h.store(self.root) as c:
            prior=c.execute("SELECT url,payload,published FROM archive ORDER BY url").fetchall()
            result=h.next_step(c,self.root,'fed',YEAR,request=self.fed,sleep=lambda _:None,approval=(2,preview['manifestSHA256']))
            self.assertEqual(result['inserted'],2)
            self.assertEqual(c.execute("SELECT url,payload,published FROM archive WHERE published LIKE '2008-%' ORDER BY url").fetchall(),prior)
            self.assertEqual(c.execute("SELECT complete FROM import_progress WHERE source='fed' AND year=2008").fetchone(),(1,))
    def test_same_count_changed_metadata_or_wrong_count_refused(self):
        self.seed()
        preview=self.preview()
        def changed(url):return self.fed(url).replace(b'Financial markets fixture',b'Financial markets changed')
        with h.store(self.root) as c:
            for req,count in [(changed,2),(self.fed,1)]:
                with self.assertRaises(ValueError):h.next_step(c,self.root,'fed',YEAR,request=req,sleep=lambda _:None,approval=(count,preview['manifestSHA256']))
                self.assertEqual(c.execute('SELECT count(*) FROM archive').fetchone()[0],233)
                self.assertIsNone(c.execute('SELECT complete FROM import_progress WHERE year=2009').fetchone())
    def test_ons_empty_month_audit_is_distinct_from_coverage(self):
        self.seed()
        preview=self.preview('ons',2008,lambda _:EMPTY)
        with h.store(self.root) as c:
            result=h.next_step(c,self.root,'ons',2008,request=lambda _:EMPTY,sleep=lambda _:None,approval=(0,preview['manifestSHA256']))
            self.assertEqual(result['inserted'],0)
            self.assertFalse(result['complete'])
            fed,ons=h.publisher_progress(c,'main')
            self.assertEqual(fed['yearCounts'][0]['stored'],233)
            self.assertNotIn(2008,fed['unprocessedTargetYears'])
            self.assertEqual(ons['emptySourceMonths'],[{'year':2008,'month':1}])
            self.assertEqual(ons['completedYears'],0)
            self.assertEqual(ons['yearCounts'],[])
    def test_preview_respects_cooldown_and_does_not_write_status(self):
        self.seed()
        with h.store(self.root) as c,c:c.execute("INSERT INTO source_pause VALUES('fed',500)")
        original=(self.root/h.NAME).read_bytes()
        with self.assertRaises(h.Paused):h.preview_collection(self.root,'fed',YEAR,request=lambda _:self.fail('cooldown'),clock=lambda:100)
        self.assertEqual((self.root/h.NAME).read_bytes(),original)
    def test_backup_inventory_and_explicit_retirement(self):
        self.seed()
        with patch.object(h.shutil,'disk_usage',return_value=type('Disk',(),{'free':1024**3})()):
            first=h.backup_history(self.root)
            second=h.backup_history(self.root)
            self.assertEqual(len(h.backup_inventory(self.root)['snapshots']),2)
            for name,digest in [(second['filename'],second['sha256']),(first['filename'],'0'*64),('../macroscope.db',first['sha256'])]:
                with self.assertRaises(ValueError):h.backup_inventory(self.root,name,digest)
            self.assertEqual(len(h.backup_inventory(self.root)['snapshots']),2)
            result=h.backup_inventory(self.root,first['filename'],first['sha256'])
            self.assertEqual(result['retired'],first['filename'])
            self.assertEqual(result['snapshots'][0]['filename'],second['filename'])
            with self.assertRaises(ValueError):h.backup_inventory(self.root,second['filename'],second['sha256'])
            self.assertEqual(len(h.backup_inventory(self.root)['snapshots']),1)
            self.assertEqual(h.backup_history(self.root)['records'],233)
    def test_corrupt_snapshot_blocks_retirement_and_new_snapshot(self):
        self.seed()
        with patch.object(h.shutil,'disk_usage',return_value=type('Disk',(),{'free':1024**3})()):
            first=h.backup_history(self.root);second=h.backup_history(self.root)
            damaged=self.root/'historical_backups'/second['filename']
            damaged.write_bytes(b'corrupt fixture')
            with self.assertRaises((ValueError,sqlite3.Error)):h.backup_inventory(self.root,first['filename'],first['sha256'])
            self.assertTrue((damaged.parent/first['filename']).exists())
            self.assertTrue(damaged.exists())
    def test_cli_requires_exact_approval_and_single_step(self):
        cases=[['--source','fed','--year','2009','--confirm-import'],['--source','fed','--year','2009','--confirm-import','--expected-count','2','--expected-manifest','a'*64,'--steps','2'],['--preview','--source','fed','--year','2009'],['--retire-backup','historical-20080101T000000000000Z.db']]
        with patch.dict(os.environ,{'MACROSCOPE_HISTORICAL_IMPORT':'1'}),patch.object(h,'store') as store,patch.object(h,'fetch') as fetch:
            for args in cases:
                with patch('sys.argv',['historical_archive.py']+args),self.assertRaises(SystemExit):h.main()
            store.assert_not_called();fetch.assert_not_called()
    def test_preview_rejects_unsafe_file(self):
        target=self.root/'fixture';target.write_text('preserve')
        (self.root/h.NAME).symlink_to(target)
        with self.assertRaises(ValueError):self.preview()
        self.assertEqual(target.read_text(),'preserve')
if __name__=='__main__':unittest.main()
