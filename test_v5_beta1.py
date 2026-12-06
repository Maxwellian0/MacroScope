import gzip
import json
import threading
import time
import unittest
from http.client import HTTPConnection
from unittest.mock import patch
import server as s
import site_pages as site
from test_v5_staging import StagingTests

class BetaTests(StagingTests):
    def test_private_policy_routes(self):
        for path in ('/policies','/favicon.svg','/robots.txt','/sitemap.xml','/missing'):
            self.assertEqual(self.req(path,auth=False)[0],401)
        status,h,body=self.req('/policies')
        self.assertEqual(status,200);self.assertIn(b'Staging drafts',body)
        self.assertEqual(h['X-Robots-Tag'],'noindex, nofollow')
        self.assertIn(b'Disallow: /',self.req('/robots.txt')[2])
        self.assertEqual(self.req('/sitemap.xml')[0],404)
        self.assertEqual(self.req('/favicon.svg')[1]['Content-Type'],'image/svg+xml')
        self.assertIn(b'Page not found',self.req('/missing')[2])
        self.assertEqual(self.req('/api/missing')[0],404)
        self.assertEqual(self.req('/admin')[0],401)

    def test_compressed_static_not_api(self):
        for path in ('/','/policies','/api/state'):
            conn=HTTPConnection('127.0.0.1',self.httpd.server_port,timeout=5)
            try:
                conn.request('GET',path,headers={'Authorization':self.basic,'Accept-Encoding':'gzip'})
                r=conn.getresponse();body=r.read();self.assertEqual(r.status,200)
                if path.startswith('/api/'):self.assertIsNone(r.getheader('Content-Encoding'));json.loads(body)
                else:
                    self.assertEqual(r.getheader('Content-Encoding'),'gzip')
                    self.assertEqual(r.getheader('Vary'),'Accept-Encoding')
                    self.assertEqual(gzip.decompress(body),self.req(path)[2])
            finally:conn.close()
        self.assertFalse(site.accepts_gzip('gzip;q=0, *;q=1'))
        self.assertTrue(site.accepts_gzip('br, gzip;q=.5'))
        self.assertFalse(site.accepts_gzip('gzip;q=invalid'))

    def test_admin_survives_reinit(self):
        with patch.dict('os.environ',{'MACROSCOPE_ADMIN_SETUP_KEY':'test-only-key-1234567890123456789012345'}):
            status,h,_=self.req('/api/action',{'action':'signup','name':'owner','password':'test-password-fixture'});self.assertEqual(status,200)
            cookie=h['Set-Cookie'].split(';')[0]
            status,h,_=self.req('/api/mod',{'action':'claim','key':'test-only-key-1234567890123456789012345'},cookie=cookie);self.assertEqual(status,200);cookie=h['Set-Cookie'].split(';')[0]
        s.init()
        self.assertEqual(json.loads(self.req('/api/mod',cookie=cookie)[2])['role'],'admin')
        self.assertEqual(self.req('/admin',cookie=cookie)[0],200)

class CacheTests(unittest.TestCase):
    def test_concurrent_refresh_coalesced(self):
        calls=[];results=[];barrier=threading.Barrier(5)
        def fetch():
            calls.append(1);time.sleep(.02);return {'value':7}
        def worker():
            barrier.wait();results.append(s.cached('beta-test',fetch))
        with patch.object(s,'CACHE',{}):
            threads=[threading.Thread(target=worker) for _ in range(5)]
            for t in threads:t.start()
            for t in threads:t.join(3)
        self.assertEqual(len(calls),1);self.assertEqual(results,[{'value':7}]*5)
    def test_sitemap_excludes_private_pages(self):
        result=site.public_sitemap('https://example.test')
        self.assertIn(b'https://example.test/research',result)
        self.assertNotIn(b'/admin',result);self.assertNotIn(b'/api/',result)
        with self.assertRaises(ValueError):site.public_sitemap('http://example.test')

if __name__=='__main__':unittest.main()
