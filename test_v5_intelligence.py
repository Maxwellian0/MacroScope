import json
import time
import unittest
from contextlib import closing
from unittest.mock import patch
import server as s
import intelligence as e
from test_v5_staging import StagingTests


class IntelligenceTests(StagingTests):
    def mock(self,code,end,mutate=None):
        rows=[{'countryiso3code':c,'date':str(y),'indicator':{'id':code},'value':(1.5 if c=='GBR' else 2.0 if c=='USA' else None)} for c in e.COUNTRIES for y in range(e.START,end+1)]
        data=[{'pages':1,'total':len(rows),'lastupdated':'2025-01-01'},rows]
        if mutate:mutate(data)
        return lambda url:json.dumps(data).encode()

    def test_collection_persistence_and_source_errors(self):
        code='NY.GDP.MKTP.KD.ZG';end=2024
        self.assertTrue(e.refresh(s.conn,self.mock(code,end),code,end))
        self.assertFalse(e.refresh(s.conn,self.mock(code,end,lambda d:d[0].update(pages=2)),code,end))
        self.assertFalse(e.refresh(s.conn,self.mock(code,end,lambda d:d[1][0].update(value=True)),code,end))
        s.init()
        with closing(s.conn()) as c:
            d=e.series(c,code,['GBR','USA','VNM'],2023,end,end)
            self.assertEqual(d['series']['GBR'],{'2023':1.5,'2024':1.5});self.assertEqual(d['series']['VNM'],{})
            self.assertEqual(d['ranking'][0]['country'],'USA');self.assertEqual(d['source']['status'],'failed');self.assertTrue(d['source']['stale']);self.assertIsNotNone(d['source']['successful'])
        self.assertFalse(e.refresh(s.conn,self.mock(code,end,lambda d:d[1].pop()),code,end))
        self.assertTrue(e.refresh(s.conn,self.mock(code,end),code,end))
        with closing(s.conn()) as c:self.assertFalse(e.series(c,code,['GBR'],end,end,end)['source']['stale'])

    def test_research_routes_and_admin_preservation(self):
        self.assertEqual(self.req('/research',auth=False)[0],401);self.assertEqual(self.req('/research')[0],200)
        data=json.loads(self.req('/api/research/catalog')[2]);self.assertEqual(len(data['countries']),36);self.assertEqual(len(data['metrics']),18)
        self.assertEqual(self.req('/api/research?metric=unknown')[0],400);self.assertEqual(self.req('/api/research?countries=GBR,GBR')[0],400);self.assertEqual(self.req('/api/research?start=x')[0],400)
        self.assertEqual(self.req('/api/research?start=2023&end=2024&year=2024')[0],200)
        status,h,_=self.req('/api/action',{'action':'signup','name':'owner','password':'test-password-fixture'});self.assertEqual(status,200);cookie=h['Set-Cookie'].split(';')[0]
        with patch.dict('os.environ',{'MACROSCOPE_ADMIN_SETUP_KEY':'test-only-key-1234567890123456789012345'}):
            status,h,_=self.req('/api/mod',{'action':'claim','key':'test-only-key-1234567890123456789012345'},cookie=cookie);self.assertEqual(status,200);cookie=h['Set-Cookie'].split(';')[0]
        self.assertEqual(self.req('/api/action',{'action':'post','title':'Research','body':'Test','topic':'Growth','region':'Global'},cookie=cookie)[0],200)
        s.init();s.init();d=json.loads(self.req('/api/mod',cookie=cookie)[2]);self.assertEqual(d['role'],'admin');self.assertEqual(d['counts']['Discussions'],1);self.assertEqual(len(d['sources']),19)
        self.assertEqual(self.req('/api/mod',auth=False)[0],401)

if __name__=='__main__':unittest.main()
