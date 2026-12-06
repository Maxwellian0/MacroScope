"""Adversarial checks against synthetic local MacroScope accounts only."""
import json, os, time, unittest
from http.client import HTTPConnection
from unittest.mock import patch
import server as s
import security_review as hardening
import test_v5_staging as base

class InputTests(unittest.TestCase):
    def test_strict_json(self):
        for raw in (b'{"action":"login","action":"signup"}',b'{"x":{"a":1,"a":2}}',b'{"x":NaN}',b'{"x":1e999}',b'{"x":"\\ud800"}',b'{"x":"\\u0000"}',b'\xff',b'['*40+b'0'+b']'*40):
            with self.subTest(raw=raw[:50]):
                with self.assertRaisesRegex(ValueError,'^Invalid JSON$'):hardening.parse_json(raw)
        self.assertEqual(hardening.parse_json(b'{"action":"post","body":"line\\nline"}')['body'],'line\nline')

class SecurityReviewTests(base.StagingTests):
    pw='synthetic-security-password-123'
    key='synthetic-owner-setup-key-only-123456'
    def signup(self,name):
        st,h,_=self.req('/api/action',{'action':'signup','name':name,'password':self.pw});self.assertEqual(st,200);return h['Set-Cookie'].split(';')[0]
    def login(self,name):
        st,h,_=self.req('/api/action',{'action':'login','name':name,'password':self.pw});self.assertEqual(st,200);return h['Set-Cookie'].split(';')[0]
    def mod(self,cookie,action,**data):return self.req('/api/mod',{'action':action,**data},cookie=cookie)
    def act(self,cookie,action,**data):return self.req('/api/action',{'action':action,**data},cookie=cookie)
    def data(self,path,cookie=None):return json.loads(self.req(path,cookie=cookie)[2])
    def claim(self,cookie):
        with patch.dict(os.environ,{'MACROSCOPE_ADMIN_SETUP_KEY':self.key}):
            st,h,_=self.mod(cookie,'claim',key=self.key)
        self.assertEqual(st,200);return h['Set-Cookie'].split(';')[0]
    def test_privilege_elevation_rotates_all_sessions(self):
        a=self.signup('owner');old2=self.login('owner');owner=self.claim(a)
        self.assertNotEqual(owner,a)
        for old in (a,old2):
            self.assertIsNone(self.data('/api/state',old)['user']);self.assertEqual(self.mod(old,'announce',body='test',reason='test')[0],403)
        self.assertEqual(self.data('/api/mod',owner)['role'],'admin')
        m=self.signup('member');other=self.login('member')
        with s.transaction() as c:
            c.execute("INSERT INTO account_challenges VALUES('member','reset','synthetic','m@example.test','credential',?)",(time.time()+900,))
            c.execute("INSERT INTO account_mfa_pending VALUES('member',?,'credential',?)",(b'synthetic',time.time()+900))
        self.assertEqual(self.mod(owner,'promote',target='member',reason='test')[0],200)
        for old in (m,other):self.assertIsNone(self.data('/api/state',old)['user'])
        with s.transaction() as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM account_challenges WHERE name='member'").fetchone()[0],0)
            self.assertEqual(c.execute("SELECT COUNT(*) FROM account_mfa_pending WHERE name='member'").fetchone()[0],0)
        m=self.login('member');self.assertEqual(self.data('/api/mod',m)['role'],'moderator')
        self.assertEqual(self.mod(m,'suspend',target='owner',reason='test')[0],403)
        self.assertEqual(self.mod(owner,'demote',target='member',reason='test')[0],200)
        self.assertIsNone(self.data('/api/state',m)['user']);self.assertEqual(self.data('/api/mod',self.login('member'))['role'],'member')
    def test_case_variants_no_new_duplicates(self):
        a=self.signup('Alice');self.assertEqual(self.act(None,'signup',name='ALICE',password=self.pw)[0],400)
        # Existing exact-case legacy accounts remain accessible; no destructive migration.
        with s.transaction() as c:
            row=c.execute("SELECT salt,hash FROM users WHERE name='Alice'").fetchone();c.execute('INSERT INTO users(name,salt,hash) VALUES(?,?,?)',('alice',row[0],row[1]))
        self.assertEqual(self.data('/api/state',self.login('alice'))['user'],'alice');self.assertEqual(self.data('/api/state',a)['user'],'Alice')
    def test_invalid_fields_and_json_no_side_effect(self):
        a=self.signup('alice')
        for raw in (b'{"action":"logout","action":"post"}',b'{"action":"prefs","regions":[NaN]}',b'{"action":"prefs","topics":["\\ud800"]}'):
            c=HTTPConnection('127.0.0.1',self.httpd.server_port,timeout=5)
            try:
                c.request('POST','/api/action',raw,{'Authorization':self.basic,'Origin':self.origin,'Cookie':a,'Content-Type':'application/json'});r=c.getresponse();self.assertEqual(r.status,400);self.assertEqual(json.loads(r.read())['error'],'Invalid JSON')
            finally:c.close()
        for d in ({'regions':'Global'},{'regions':[['Global']]},{'topics':['Not a topic']}):self.assertEqual(self.act(a,'prefs',**d)[0],400)
        self.assertEqual(self.data('/api/state',a)['prefs'],{});self.assertEqual(self.act(a,'prefs',regions=['Global','Global'],topics=['Growth'])[0],200)
        self.assertEqual(self.data('/api/state',a)['prefs'],{'regions':['Global'],'topics':['Growth']})
    def test_cross_account_and_moderation_isolation(self):
        a=self.signup('alice');b=self.signup('bob');self.assertEqual(self.act(a,'post',author='bob',title='Owned',body='Text',topic='Growth',region='Global')[0],200)
        self.assertEqual(self.data('/api/state',b)['posts'][0]['author'],'alice')
        self.assertEqual(self.mod(b,'hide_post',target=1,reason='test')[0],403)
        self.assertNotIn('reports',self.data('/api/mod',b));self.assertNotIn('privacyRequests',self.data('/api/mod',b))
        st,h,raw=self.req('/api/privacy',{'action':'export','name':'alice','current':self.pw},cookie=b);self.assertEqual(st,200);self.assertEqual(h['Cache-Control'],'no-store');self.assertEqual(json.loads(raw)['account']['username'],'bob');self.assertEqual(json.loads(raw)['posts'],[])
        self.assertEqual(self.act(None,'login',name="alice' OR '1'='1",password=self.pw)[0],400)
        self.assertEqual(self.req('/api/action',{'action':'logout_all'},cookie=a,origin=False)[0],403)
        self.assertEqual(self.data('/api/state',a)['user'],'alice')
    def test_csp_headers(self):
        a=self.signup('alice')
        for path in ('/','/admin','/research','/policies','/api/state'):
            st,h,_=self.req(path,cookie=a);self.assertEqual(st,200);p=h['Content-Security-Policy'];self.assertIn("frame-ancestors 'none'",p);self.assertIn("object-src 'none'",p);self.assertIn("form-action 'self'",p)
            if path in ('/admin','/research'):
                self.assertIn("script-src 'sha256-",p);self.assertNotIn("script-src 'unsafe-inline'",p)
    def test_sentiment_small_cohort_and_export(self):
        a=self.signup('alice');self.req('/api/community',{'action':'sentiment','region':'Global','period':'12 months','value':1},cookie=a)
        self.assertEqual(self.data('/api/community')['sentiment'],[])
        with s.transaction() as c:
            for name,value in [('bob',-1),('charlie',0),('dan',1),('eve',1)]:s.community_action(c,name,{'action':'sentiment','region':'Global','period':'12 months','value':value})
        self.assertEqual(self.data('/api/community')['sentiment'],[{'region':'Global','period':'12 months','count':5,'counts':[1,1,3]}])
        st,_,raw=self.req('/api/privacy',{'action':'export','current':self.pw},cookie=a);self.assertEqual(st,200);self.assertEqual(json.loads(raw)['sentiment'][0]['value'],1)

if __name__=='__main__':unittest.main()
