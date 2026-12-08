import json
import sqlite3
import unittest
import archive_index as idx

class ArchiveIndexTest(unittest.TestCase):
    def setUp(self):
        self.c=sqlite3.connect(':memory:')
        self.c.execute('CREATE TABLE archive(url TEXT PRIMARY KEY,payload TEXT NOT NULL,published TEXT NOT NULL)')
        self.put(1,'UK CPI prices','2008-09-15','ONS','United Kingdom',['Inflation'])
        self.put(2,'Financial crisis response','2008-10-01','Federal Reserve','United States',['Interest rates','Growth'])
        self.put(3,'Café economy','2020-03-01','ONS','United Kingdom',['Growth'])
        idx.init(self.c)
    def tearDown(self):self.c.close()
    def put(self,i,title,published,source,region,topics):
        url='https://example.test/'+str(i)
        n={'url':url,'title':title,'date':published,'source':source,'region':region,'topics':topics}
        self.c.execute('INSERT INTO archive VALUES(?,?,?) ON CONFLICT(url) DO UPDATE SET payload=excluded.payload,published=excluded.published',(url,json.dumps(n),published))
    def page(self,**params):return idx.page(self.c,{k:[str(v)] for k,v in params.items()})
    def test_existing_rows_and_idempotent_init(self):
        idx.init(self.c);idx.init(self.c)
        self.assertEqual(self.page()['total'],3)
        self.assertEqual(self.c.execute('SELECT count(*) FROM archive_fts').fetchone()[0],3)
        self.assertEqual(self.page()['coverage']['earliest'],'2008-09-15')
        self.assertEqual(self.page()['coverage']['latest'],'2020-03-01')
        self.assertEqual(self.page()['coverage']['sources'],['Federal Reserve','ONS'])
    def test_alias_and_multiword_queries(self):
        self.assertEqual(self.page(q='uk CPI')['total'],1)
        self.assertEqual(self.page(q='USA crisis')['total'],1)
        self.assertEqual(self.page(q='cafe')['total'],1)
        self.assertEqual(self.page(q='prices')['total'],1)
        self.assertEqual(self.page(q='zzz')['total'],0)
        self.assertEqual(self.page(q='crisi')['total'],1)
    def test_combined_filters_and_sort(self):
        p=self.page(source='ONS',region='United Kingdom',topic='Inflation',**{'from':'2008-09-15','to':'2008-09-15'})
        self.assertEqual(p['total'],1);self.assertEqual(p['items'][0]['title'],'UK CPI prices')
        self.assertEqual(self.page(sort='oldest')['items'][0]['title'],'UK CPI prices')
        self.assertEqual(self.page()['items'][0]['title'],'Café economy')
    def test_paginate_and_coverage(self):
        p=self.page(limit=1);self.assertEqual(len(p['items']),1);self.assertEqual(p['total'],3);self.assertEqual(p['nextOffset'],1)
        p2=self.page(limit=1,offset=1);self.assertNotEqual(p['items'][0]['url'],p2['items'][0]['url'])
        self.assertIsNone(self.page(limit=1,offset=2)['nextOffset'])
        self.assertEqual(self.page(q='UK')['coverage']['total'],3)
    def test_sync_insert_update_delete(self):
        self.put(4,'Test new article','2024-01-01','ECB','Euro area',['Growth'])
        self.assertEqual(self.page(q='Eurozone')['total'],1)
        self.put(4,'Replacement headline','2024-01-01','ECB','Euro area',['Growth'])
        self.assertEqual(self.page(q='article')['total'],0)
        self.assertEqual(self.page(q='replacement')['total'],1)
        self.c.execute('DELETE FROM archive WHERE url=?',('https://example.test/4',))
        self.assertEqual(self.page(q='replacement')['total'],0)
    def test_invalid_filters(self):
        for p in ({'limit':0},{'limit':101},{'offset':-1},{'offset':1000001},{'sort':'random'},{'from':'2008-02-30'},{'from':'2020-01-01','to':'2000-01-01'},{'q':'x'*201},{'q':' '.join(['word']*17)}):
            with self.subTest(p=p),self.assertRaises(ValueError):self.page(**p)
        with self.assertRaises(ValueError):idx.page(self.c,{'limit':['1','2']})
    def test_search_operators_are_literal(self):
        self.assertEqual(self.page(q='CPI OR crisis')['total'],0)
        self.assertEqual(self.page(q='"crisis"')['total'],1)
        self.assertEqual(self.page(source="ONS' OR '1'='1")['total'],0)
    def test_large_fixture_bounded_response(self):
        for i in range(10,10010):self.put(i,'Synthetic historic output '+str(i),'1999-01-01','Fixture','Global',['Growth'])
        p=self.page(q='synthetic historic',limit=100,offset=9900)
        self.assertEqual(p['total'],10000);self.assertEqual(len(p['items']),100);self.assertIsNone(p['nextOffset'])
        self.assertEqual(p['coverage']['total'],10003)

if __name__=='__main__':unittest.main()
