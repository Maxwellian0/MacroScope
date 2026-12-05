import json
import unittest
from urllib.error import HTTPError
from unittest.mock import patch
from contextlib import closing
import intelligence as e
import server as s
from test_v5_staging import StagingTests

class CollectionFixTests(StagingTests):
    def test_sparse_paginated_results(self):
        code='NY.GDP.MKTP.KD.ZG'
        def row(country,year,value):return {'countryiso3code':country,'date':str(year),'indicator':{'id':code},'value':value}
        pages=[[row('GBR',2023,0.4),row('USA',2023,2.9)],[row('GBR',2024,None),row('USA',2024,2.8)]]
        def request(url):
            page=int(url.rsplit('=',1)[-1]);return json.dumps([{'page':page,'pages':2,'total':4,'lastupdated':'2025-01-01'},pages[page-1]])
        self.assertTrue(e.refresh(s.conn,request,code,2026))
        with closing(s.conn()) as c:
            data=e.series(c,code,['GBR','USA'],2023,2026,2024)
            self.assertEqual(data['series'],{'GBR':{'2023':0.4},'USA':{'2023':2.9,'2024':2.8}})
        pages[1].pop()
        self.assertFalse(e.refresh(s.conn,request,code,2026))
        with closing(s.conn()) as c:
            self.assertEqual(e.series(c,code,['USA'],2023,2026,2024)['series']['USA']['2024'],2.8)
            self.assertIn('Incomplete',e.series(c,code,['USA'],2023,2026,2024)['source']['detail'])

    def test_news_partial_is_independent(self):
        a={'title':'ONS GDP','url':'https://www.ons.gov.uk/example','date':'2025-01-01'}
        def fail(*args):raise HTTPError('https://example.test',403,'Forbidden',None,None)
        self.assertEqual(e.refresh_news(s.conn,fail,lambda upcoming:{'items':[a]},s.archive_store),'partial')
        self.assertTrue(any(x['url']==a['url'] for x in s.archive_items()['items']))
        b={'title':'Fed GDP','url':'https://www.federalreserve.gov/example','date':'2025-01-01'}
        self.assertEqual(e.refresh_news(s.conn,lambda:{'items':[b],'sourcesOnline':1,'sourcesTotal':1},fail,s.archive_store),'partial')
        self.assertTrue(any(x['url']==b['url'] for x in s.archive_items()['items']))
        with closing(s.conn()) as c:self.assertIn('ONS: HTTP 403',next(x for x in e.statuses(c) if x['key']=='news')['detail'])

    def test_feed_validation(self):
        specs=[('Good','Global','Growth','https://example.test/rss'),('Bad','Global','Growth','https://example.test/html')]
        def request(url):return b'<rss><channel><item><title>GDP</title><link>/release</link></item></channel></rss>' if url.endswith('rss') else b'<html></html>'
        with patch.object(s,'FEEDS',specs),patch.object(s,'request',request),patch.object(s,'CACHE',{}):
            data=s.news();self.assertEqual(data['sourcesOnline'],1);self.assertEqual(data['items'][0]['url'],'https://example.test/release');self.assertIn('Bad / Growth',data['sourceErrors'][0])

if __name__=='__main__':unittest.main()
