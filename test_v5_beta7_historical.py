import contextlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import urllib.parse
import urllib.error

import archive_index as idx
import historical_archive as h
import server

YEAR=2008
FED_INDEX=b'<a href="/newsevents/pressreleases/2008all.htm">2008</a>'
FED_PAGE=b'<a href="monetary20081230b.htm">Monetary policy and financial markets</a><a href="https://evil.example/monetary20081231a.htm">Fake monetary policy</a>'
def ons_row(i,month=1,**extra):
    return {'uri':'/releases/fixture'+str(i),'description':{'published':True,'title':'Consumer price inflation '+str(i),'release_date':f'2008-{month:02d}-01T09:30:00Z',**extra}}
def ons_page(items,total):return json.dumps({'releases':items,'breakdown':{'total':total}}).encode()

class HistoricalTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.space=patch.object(h,'space');self.space.start()
    def tearDown(self):
        self.space.stop();self.tmp.cleanup()
    def step(self,c,source,request):return h.next_step(c,self.root,source,YEAR,request=request,sleep=lambda _:None)
    def test_fed_index_and_year_validation(self):
        url=h.fed_year_url(FED_INDEX,YEAR)
        self.assertEqual(url,h.FED_ROOT+'2008all.htm')
        items=h.parse_fed(FED_PAGE,url,YEAR)
        self.assertEqual(len(items),1);self.assertEqual(items[0]['date'],'2008-12-30')
        self.assertIn('Interest rates',items[0]['topics'])
        self.assertRaises(ValueError,h.fed_year_url,b'<a href="https://evil.example/2008all.htm">2008</a>',YEAR)
        self.assertRaises(ValueError,h.parse_fed,b'<html>changed markup</html>',url,YEAR)
    def test_canonical_duplicates_and_host_rejection(self):
        u='https://www.federalreserve.gov/newsevents/pressreleases/monetary20081230b.htm'
        self.assertEqual(h.canonical_url(u+'?tracking=1#x'),u)
        self.assertEqual(h.canonical_url(u.replace('https://www.','http://')),u)
        for x in ['https://www.federalreserve.gov.evil.example/newsevents/pressreleases/monetary20081230b.htm','https://user@www.ons.gov.uk/releases/a','https://www.ons.gov.uk:443/releases/a','https://www.ons.gov.uk/releases/../a','file:///etc/passwd']:
            self.assertIsNone(h.canonical_url(x))
        self.assertRaises(ValueError,h.fetch,'https://evil.example/')
    def test_ons_published_only_and_shape(self):
        result,n,total=h.parse_ons(ons_page([ons_row(1),ons_row(2,cancelled=True),ons_row(3,published=False)],3),YEAR,1,0)
        self.assertEqual((len(result),n,total),(1,3,3))
        self.assertEqual(result[0]['source'],'ONS')
        self.assertRaises(ValueError,h.parse_ons,ons_page([ons_row(4,2)],1),YEAR,1,0)
        self.assertRaises(ValueError,h.parse_ons,ons_page([],1),YEAR,1,0)
        row=ons_row(5);row['uri']='//evil.example/releases/a'
        self.assertRaises(ValueError,h.parse_ons,ons_page([row],1),YEAR,1,0)
    def test_fed_resume_and_no_duplicate_insert(self):
        calls=[]
        def req(url):calls.append(url);return FED_INDEX if url==h.FED_INDEX else FED_PAGE
        with h.store(self.root) as c:
            self.assertTrue(self.step(c,'fed',req)['complete'])
            self.assertEqual(c.execute('SELECT count(*) FROM archive').fetchone()[0],1)
        with h.store(self.root) as c:
            self.assertEqual(self.step(c,'fed',req)['inserted'],0)
            self.assertEqual(len(calls),2)
            self.assertEqual(c.execute('PRAGMA integrity_check').fetchone()[0],'ok')
    def test_ons_resume_atomic_and_duplicates(self):
        with h.store(self.root) as c:
            first=self.step(c,'ons',lambda _:ons_page([ons_row(i) for i in range(100)],101))
            self.assertEqual((first['offset'],first['inserted']),(100,100))
        with h.store(self.root) as c:
            def second(url):
                offset=urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)['offset']
                if offset==['0']:return ons_page([ons_row(i) for i in range(100)],101)
                self.assertEqual(offset,['100'])
                return ons_page([ons_row(100)],101)
            result=self.step(c,'ons',second)
            self.assertEqual((result['month'],result['offset'],result['inserted']),(2,0,1))
            self.assertEqual(c.execute('SELECT count(*) FROM archive').fetchone()[0],101)
    def test_ons_changed_count_does_not_advance(self):
        with h.store(self.root) as c:
            self.step(c,'ons',lambda _:ons_page([ons_row(i) for i in range(100)],101))
            with self.assertRaises(ValueError):self.step(c,'ons',lambda _:ons_page([ons_row(101)],102))
            self.assertEqual(c.execute('SELECT offset,expected_total FROM import_progress').fetchone(),(100,101))
    def test_rate_limit_persists(self):
        def paused(_):raise h.Paused(120)
        with h.store(self.root) as c:
            with self.assertRaises(h.Paused):h.next_step(c,self.root,'ons',YEAR,request=paused,clock=lambda:100)
        with h.store(self.root) as c:
            with self.assertRaises(h.Paused):h.next_step(c,self.root,'ons',YEAR,request=lambda _:self.fail('network should not run'),clock=lambda:150)
            self.assertEqual(c.execute('SELECT count(*) FROM import_progress').fetchone()[0],0)
    def test_row_cap_rolls_back_records_and_checkpoint(self):
        with h.store(self.root) as c,patch.object(h,'ROW_CAP',1):
            with self.assertRaises(ValueError):self.step(c,'ons',lambda _:ons_page([ons_row(0),ons_row(1)],2))
            self.assertEqual(c.execute('SELECT count(*) FROM archive').fetchone()[0],0)
            self.assertEqual(c.execute('SELECT count(*) FROM import_progress').fetchone()[0],0)
    def test_storage_guard_and_symlink(self):
        self.space.stop()
        try:
            with patch.object(h.shutil,'disk_usage',return_value=type('Disk',(),{'free':h.RESERVE})()):
                with self.assertRaises(ValueError):
                    with h.store(self.root):pass
            self.assertFalse((self.root/h.NAME).exists())
        finally:self.space.start()
        if hasattr(os,'symlink'):
            target=self.root/'target';target.write_text('preserve')
            (self.root/h.NAME).symlink_to(target)
            with self.assertRaises(ValueError):
                with h.store(self.root):pass
            self.assertEqual(target.read_text(),'preserve')
    def test_separate_database_merged_queries(self):
        main=self.root/'macroscope.db'
        with contextlib.closing(sqlite3.connect(main)) as c,c:
            c.execute('CREATE TABLE users(name TEXT)')
            c.execute("INSERT INTO users VALUES('synthetic-member')")
            c.execute('CREATE TABLE archive(url TEXT PRIMARY KEY,payload TEXT NOT NULL,published TEXT NOT NULL)')
            idx.init(c)
            item=h.record('fed',h.FED_ROOT+'monetary20081230b.htm','Original monetary policy','2008-12-30',['Interest rates'])
            item['url']+='?tracking=1'
            c.execute('INSERT INTO archive VALUES(?,?,?)',(item['url'],json.dumps(item),item['date']))
        with h.store(self.root) as c:
            self.step(c,'fed',lambda url:FED_INDEX if url==h.FED_INDEX else FED_PAGE)
            self.step(c,'ons',lambda _:ons_page([ons_row(1)],1))
        with patch.object(server,'DB',main):
            result=server.archive_items()
            self.assertEqual(result['total'],2)
            self.assertEqual(result['coverage']['historical'],1)
            self.assertEqual(server.archive_items({'q':['inflation']})['total'],1)
            self.assertEqual(server.archive_items({'source':['ONS'],'region':['United Kingdom']})['total'],1)
            self.assertEqual(server.archive_items({'limit':['1']})['nextOffset'],1)
        with contextlib.closing(sqlite3.connect(main)) as c:
            self.assertEqual(c.execute('SELECT name FROM users').fetchone()[0],'synthetic-member')
            self.assertEqual(c.execute('SELECT count(*) FROM archive').fetchone()[0],1)
            self.assertIsNone(c.execute("SELECT name FROM sqlite_master WHERE name='import_progress'").fetchone())
    def test_corrupt_history_does_not_hide_original_archive(self):
        main=self.root/'macroscope.db'
        with contextlib.closing(sqlite3.connect(main)) as c,c:
            c.execute('CREATE TABLE archive(url TEXT PRIMARY KEY,payload TEXT NOT NULL,published TEXT NOT NULL)')
            idx.init(c)
            item=h.record('fed',h.FED_ROOT+'monetary20081230b.htm','Original monetary policy','2008-12-30',['Interest rates'])
            c.execute('INSERT INTO archive VALUES(?,?,?)',(item['url'],json.dumps(item),item['date']))
        with patch.object(server,'DB',main):
            self.assertEqual(server.archive_items()['total'],1)
            self.assertFalse((self.root/h.NAME).exists())
            path=self.root/h.NAME
            path.write_bytes(b'invalid SQLite file');path.chmod(0o600)
            result=server.archive_items()
            self.assertEqual(result['total'],1)
            self.assertTrue(result['coverage']['historicalUnavailable'])
            self.assertEqual(path.read_bytes(),b'invalid SQLite file')
    def test_network_response_limits_and_cooldown(self):
        class Response:
            headers={}
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def read(self,n):return b'x'*n
        with patch.object(h.urllib.request,'build_opener') as build,patch.object(h,'MAX_RESPONSE',16):
            build.return_value.open.return_value=Response()
            with self.assertRaises(ValueError):h.fetch(h.FED_INDEX)
        with patch.object(h.urllib.request,'build_opener') as build:
            build.return_value.open.side_effect=urllib.error.HTTPError(h.ONS_API,429,'blocked',{'Retry-After':'123'},None)
            with self.assertRaises(h.Paused) as exc:h.fetch(h.ONS_API)
            self.assertEqual(exc.exception.seconds,123)
        with self.assertRaises(ValueError):h.NoRedirect().redirect_request(None,None,302,'redirect',{},'https://example.test')
    def test_disabled_cli_does_not_touch_files(self):
        with patch.dict(os.environ,{'MACROSCOPE_HISTORICAL_IMPORT':'0'}),patch('sys.argv',['historical_archive.py','--source','fed','--year','2008','--confirm-import']),patch.object(h,'store') as store,patch.object(h,'fetch') as fetch:
            with self.assertRaises(SystemExit):h.main()
            store.assert_not_called();fetch.assert_not_called()

if __name__=='__main__':unittest.main()
