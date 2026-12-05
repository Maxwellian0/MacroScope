"""Regression tests for alpha.2 authentication, legacy migration and abuse controls."""
import hashlib
import json
import secrets
import time
import unittest
from unittest.mock import patch
import security as sec
import server as s
from test_v5_staging import StagingTests


class SecurityTests(StagingTests):
    def setUp(self):
        super().setUp()
        p=patch.object(s,'LIMITS',sec.Limits());p.start();self.addCleanup(p.stop)

    def act(self,action,cookie=None,**data):
        return self.req('/api/action',{'action':action,**data},cookie=cookie)

    def test_legacy_migration(self):
        salt=secrets.token_hex(16);pw='legacy123';token=secrets.token_urlsafe(32)
        old=hashlib.pbkdf2_hmac('sha256',pw.encode(),bytes.fromhex(salt),300000).hex()
        with s.transaction() as c:
            c.execute('INSERT INTO users(name,salt,hash) VALUES(?,?,?)',('legacy',salt,old))
            c.execute('INSERT INTO sessions VALUES(?,?,?)',(token,'legacy',time.time()+3600))
            c.execute('INSERT INTO posts(author,title,body,topic,region,created) VALUES(?,?,?,?,?,?)',('legacy','Old post','Old analysis','Growth','Global',s.now()))
            c.execute('INSERT INTO forecasts VALUES(?,?,?,?,?)',('uk-cpi','legacy',65,'Old forecast',s.now()))
        s.init();s.init()
        state=json.loads(self.req('/api/state',cookie='msid='+token)[2])
        self.assertEqual(state['user'],'legacy');self.assertEqual(state['posts'][0]['title'],'Old post');self.assertEqual(state['forecasts'][0]['probability'],65)
        with s.transaction() as c:self.assertEqual(c.execute('SELECT token FROM sessions').fetchone()[0],sec.digest(token))
        status,h,_=self.act('login',cookie='msid='+token,name='legacy',password=pw)
        self.assertEqual(status,200)
        with s.transaction() as c:self.assertTrue(c.execute('SELECT hash FROM users').fetchone()[0].startswith('pbkdf2-sha256$600000$'))
        self.assertIsNone(json.loads(self.req('/api/state',cookie='msid='+token)[2])['user'])

    def test_password_change_and_revocation(self):
        self.assertEqual(self.act('signup',name='alice',password='short')[0],400)
        pw='a-secure-test-password';new='another-test-password'
        status,h,_=self.act('signup',name='alice',password=pw);self.assertEqual(status,200);c1=h['Set-Cookie'].split(';')[0]
        status,h,_=self.act('login',name='alice',password=pw);self.assertEqual(status,200);c2=h['Set-Cookie'].split(';')[0]
        self.assertEqual(self.act('change_password',cookie=c1,current='wrong',new_password=new)[0],401)
        self.assertEqual(self.act('change_password',cookie=c1,current=pw,new_password=new)[0],200)
        for c in (c1,c2):self.assertIsNone(json.loads(self.req('/api/state',cookie=c)[2])['user'])
        self.assertEqual(self.act('login',name='alice',password=pw)[0],401)
        status,h,_=self.act('login',name='alice',password=new);self.assertEqual(status,200);c3=h['Set-Cookie'].split(';')[0]
        self.assertEqual(self.act('logout_all',cookie=c3)[0],200)
        self.assertIsNone(json.loads(self.req('/api/state',cookie=c3)[2])['user'])

    def test_throttling(self):
        for _ in range(8):self.assertEqual(self.act('login',name='nobody',password='invalid')[0],401)
        status,h,_=self.act('login',name='nobody',password='invalid')
        self.assertEqual(status,429);self.assertIn('Retry-After',h)
        status,h,_=self.act('signup',name='alice',password='a-long-test-password');self.assertEqual(status,200);cookie=h['Set-Cookie'].split(';')[0]
        for i in range(5):self.assertEqual(self.act('post',cookie=cookie,title=f'Post {i}',body='test',topic='Growth',region='Global')[0],200)
        self.assertEqual(self.act('post',cookie=cookie,title='Spam',body='test',topic='Growth',region='Global')[0],429)

if __name__=='__main__':unittest.main()
