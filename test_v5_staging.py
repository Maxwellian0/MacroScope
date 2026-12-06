"""Offline regression tests for the first v0.5 staging milestone."""
import base64
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from unittest.mock import patch
import server as s
from launch_config import settings, backup_database


class ResponseHeaders(dict):
    # HTTP header field names are case-insensitive; ASGI emits lower-case names.
    def __init__(self, pairs):super().__init__((k.lower(),v) for k,v in pairs)
    def __getitem__(self,key):return super().__getitem__(key.lower())
    def __contains__(self,key):return super().__contains__(key.lower())
    def get(self,key,default=None):return super().get(key.lower(),default)

class StagingTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.password='a-random-test-password-123456789'
        self.origin='https://staging.example.test'
        self.env={'MACROSCOPE_MODE':'staging','RAILWAY_PROJECT_ID':'test',
                  'RAILWAY_VOLUME_MOUNT_PATH':str(self.root),'MACROSCOPE_STAGING_PASSWORD':self.password,
                  'MACROSCOPE_ORIGIN':self.origin}
        mode,db,pw,origin=settings(self.root,self.env)
        self.patcher=patch.multiple(s,MODE=mode,DB=db,STAGING_PASSWORD=pw,ORIGIN=origin,CREDENTIAL_UPGRADE=os.getenv("MACROSCOPE_TEST_UPGRADE")=="1",LIMITS=s.sec.Limits())
        self.patcher.start();self.addCleanup(self.patcher.stop)
        s.init()
        if os.getenv('MACROSCOPE_TEST_ASGI')=='1':
            from asgi_test_support import TestServer
            self.httpd=TestServer(('127.0.0.1',0),s.Handler)
        else:self.httpd=ThreadingHTTPServer(('127.0.0.1',0),s.Handler)
        self.thread=threading.Thread(target=self.httpd.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self.httpd.server_close);self.addCleanup(self.httpd.shutdown)
        if hasattr(self.httpd,'ready'):self.httpd.ready()
        self.basic='Basic '+base64.b64encode(('staging:'+self.password).encode()).decode()

    def req(self,path,body=None,auth=True,origin=True,cookie=None):
        headers={}
        if auth:headers['Authorization']=self.basic
        if origin:headers['Origin']=self.origin
        if cookie:headers['Cookie']=cookie
        if body is not None:headers['Content-Type']='application/json'
        c=HTTPConnection('127.0.0.1',self.httpd.server_port,timeout=5)
        try:
            c.request('GET' if body is None else 'POST',path,None if body is None else json.dumps(body),headers)
            r=c.getresponse();raw=r.read();return r.status,ResponseHeaders(r.getheaders()),raw
        finally:c.close()

    def test_gate_and_health(self):
        self.assertEqual(self.req('/healthz',auth=False)[0],200)
        for path in ('/','/api/state','/api/archive','/api/community'):
            status,headers,_=self.req(path,auth=False)
            self.assertEqual(status,401);self.assertIn('WWW-Authenticate',headers)
        self.assertEqual(self.req('/api/action',{'action':'signup'},auth=False)[0],401)
        self.assertEqual(self.req('/')[0],200)

    def test_configuration_fails_closed(self):
        for key in ('RAILWAY_VOLUME_MOUNT_PATH','MACROSCOPE_STAGING_PASSWORD','MACROSCOPE_ORIGIN'):
            env=dict(self.env);del env[key]
            with self.assertRaises(ValueError):settings(self.root,env)
        with self.assertRaises(ValueError):settings(self.root,{**self.env,'MACROSCOPE_MODE':'local'})
        with self.assertRaises(ValueError):settings(self.root,{'MACROSCOPE_MODE':'production'})
        self.assertEqual(settings(self.root,{})[1],self.root/'macroscope.db')

    def test_auth_and_persistence(self):
        signup={'action':'signup','name':'alice','password':'a-test-password'}
        self.assertEqual(self.req('/api/action',signup,origin=False)[0],403)
        self.assertEqual(self.req('/other',signup)[0],404)
        status,headers,_=self.req('/api/action',signup)
        self.assertEqual(status,200);self.assertIn('Secure',headers['Set-Cookie']);self.assertIn('HttpOnly',headers['Set-Cookie'])
        cookie=headers['Set-Cookie'].split(';')[0]
        self.assertEqual(self.req('/api/action',{'action':'post','title':'GDP test','body':'Research','topic':'Growth','region':'United Kingdom'},cookie=cookie)[0],200)
        self.assertEqual(self.req('/api/action',{'action':'forecast','question':'uk-cpi','probability':60,'reasoning':'Test'},cookie=cookie)[0],200)
        s.init() # reinitialization must not drop or replace data
        data=json.loads(self.req('/api/state',cookie=cookie)[2]);self.assertEqual(data['user'],'alice');self.assertEqual(data['posts'][0]['title'],'GDP test');self.assertEqual(data['forecasts'][0]['probability'],60)
        snap=backup_database(s.DB)
        with sqlite3.connect(snap) as c:
            self.assertEqual(c.execute('SELECT name FROM users').fetchone()[0],'alice')
            self.assertEqual(c.execute('SELECT title FROM posts').fetchone()[0],'GDP test')
            self.assertEqual(c.execute('SELECT probability FROM forecasts').fetchone()[0],60)
            self.assertEqual(c.execute('PRAGMA integrity_check').fetchone()[0],'ok')
        with self.assertRaises(FileExistsError):backup_database(s.DB,snap)
        self.assertEqual(self.req('/api/action',{'action':'logout'},cookie=cookie)[0],200)
        self.assertIsNone(json.loads(self.req('/api/state',cookie=cookie)[2])['user'])

if __name__=='__main__':unittest.main()
