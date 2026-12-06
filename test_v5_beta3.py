import json,time,unittest
from datetime import datetime,timezone
from unittest.mock import patch
import server as s
import privacy
import test_v5_staging as base

class PrivacyTests(base.StagingTests):
    pw='synthetic-privacy-password-123'
    def signup(self,name):
        status,h,_=self.req('/api/action',{'action':'signup','name':name,'password':self.pw});self.assertEqual(status,200);return h['Set-Cookie'].split(';')[0]
    def post(self,cookie,action,**kw):return self.req('/api/action',{'action':action,**kw},cookie=cookie)
    def privacy(self,cookie,action,**kw):return self.req('/api/privacy',{'action':action,'current':self.pw,**kw},cookie=cookie)
    def test_export_own_data_and_no_secrets(self):
        a=self.signup('alice');b=self.signup('bob');self.post(a,'post',title='My article',body='Alice research',topic='Growth',region='Global');self.post(b,'post',title='Other article',body='Bob private content',topic='Growth',region='Global')
        st,h,raw=self.privacy(a,'export',name='bob');self.assertEqual(st,200);self.assertEqual(h['Cache-Control'],'no-store');d=json.loads(raw);self.assertEqual(d['account']['username'],'alice');self.assertEqual(len(d['posts']),1);self.assertNotIn(b'Bob private content',raw);self.assertNotIn(b'"hash"',raw);self.assertNotIn(b'"salt"',raw);self.assertNotIn(b'"token"',raw)
    def test_export_reauth_and_csrf(self):
        a=self.signup('alice');self.assertEqual(self.privacy(a,'export',current='bad')[0],403);self.assertEqual(self.privacy(None,'export')[0],401);self.assertEqual(self.req('/api/privacy',{'action':'export'},cookie=a,origin=False)[0],403);self.assertEqual(self.req('/api/privacy',auth=False)[0],401)
    def test_default_requests_not_erasure(self):
        a=self.signup('alice');st,_,raw=self.privacy(a,'delete',confirm='DELETE');self.assertEqual(st,200);first=json.loads(raw)['receipt'];st,_,raw=self.privacy(a,'request_erasure');self.assertEqual(json.loads(raw)['receipt'],first);self.assertEqual(json.loads(self.req('/api/state',cookie=a)[2])['user'],'alice')
    def test_guarded_delete_preserves_others_and_rejects_reuse(self):
        a=self.signup('alice');b=self.signup('bob');self.post(a,'post',title='Alice title',body='Alice body',topic='Growth',region='Global');self.post(b,'comment',id=1,body='Bob reply');self.post(a,'comment',id=1,body='Alice reply');self.post(a,'forecast',question='uk-cpi',probability=60,reasoning='Alice forecast');self.post(b,'vote',id=1)
        with patch.object(s,'SELF_SERVICE_ERASURE',True):
            self.assertEqual(self.privacy(a,'delete',confirm='wrong')[0],400);st,h,_=self.privacy(a,'delete',confirm='DELETE');self.assertEqual(st,200);self.assertIn('Max-Age=0',h['Set-Cookie'])
        self.assertIsNone(json.loads(self.req('/api/state',cookie=a)[2])['user']);self.assertEqual(self.post(None,'signup',name='ALICE',password=self.pw)[0],400)
        with s.transaction() as c:
            self.assertIsNone(c.execute("SELECT 1 FROM users WHERE name='alice'").fetchone());self.assertEqual(c.execute('SELECT author,body FROM posts').fetchone()[:],('[deleted]','This contribution was removed.'));self.assertEqual(c.execute("SELECT body FROM comments WHERE author='bob'").fetchone()[0],'Bob reply');self.assertEqual(c.execute("SELECT COUNT(*) FROM forecasts WHERE author='alice'").fetchone()[0],0);self.assertEqual(c.execute('SELECT COUNT(*) FROM votes').fetchone()[0],1)
    def test_privileged_or_reported_require_manual_review(self):
        a=self.signup('alice');b=self.signup('bob');
        with s.transaction() as c:
            c.execute("INSERT INTO member_control(name,role) VALUES('alice','admin')");c.execute("INSERT INTO reports(reporter,kind,target,reason,created) VALUES('alice','user','bob','test','2026-12-01')")
        with patch.object(s,'SELF_SERVICE_ERASURE',True):
            self.assertEqual(self.privacy(a,'delete',confirm='DELETE')[0],200);self.assertEqual(self.privacy(b,'delete',confirm='DELETE')[0],200)
        d=json.loads(self.req('/api/mod',cookie=a)[2]);self.assertEqual(d['role'],'admin');self.assertEqual(len(d['privacyRequests']),2);self.assertNotIn('privacyRequests',json.loads(self.req('/api/mod',cookie=b)[2]));self.assertEqual(json.loads(self.req('/api/state',cookie=b)[2])['user'],'bob')
    def test_cleanup_only_expired(self):
        a=self.signup('alice');now=time.time();
        with s.transaction() as c:
            c.execute('INSERT INTO sessions VALUES(?,?,?)',('expired','alice',now-1));c.execute("INSERT INTO account_challenges VALUES('alice','verify','test','a@example.test','test',?)",(now-1,));c.execute("INSERT INTO account_mfa_pending VALUES('alice',?,'test',?)",(b'test',now+60));c.execute("INSERT INTO sentiment VALUES('alice','Global','3 months',1,?)",(datetime.fromtimestamp(now-31*86400,timezone.utc).isoformat(),));d=privacy.cleanup(c,now);self.assertEqual(d['sessions'],1);self.assertEqual(d['account_challenges'],1);self.assertEqual(d['sentiment'],1);self.assertEqual(d['account_mfa_pending'],0);self.assertEqual(c.execute('SELECT COUNT(*) FROM users').fetchone()[0],1)
    def test_profile_visibility(self):
        a=self.signup('alice');self.req('/api/community',{'action':'profile','bio':'Alice bio','interests':'GDP'},cookie=a)
        self.assertIn('alice',json.loads(self.req('/api/community')[2])['profiles'])
        self.assertEqual(self.privacy(a,'profile_visibility',visible='false')[0],400)
        self.assertEqual(self.privacy(a,'profile_visibility',visible=False)[0],200)
        self.assertNotIn('alice',json.loads(self.req('/api/community')[2])['profiles'])
        self.assertEqual(json.loads(self.privacy(a,'export')[2])['profile'][0]['bio'],'Alice bio')
        self.assertEqual(self.privacy(a,'profile_visibility',visible=True)[0],200)
        self.assertIn('alice',json.loads(self.req('/api/community')[2])['profiles'])
    def test_mfa_reauthentication_for_export(self):
        from cryptography.fernet import Fernet
        import account_recovery as recovery
        a=self.signup('alice');box=Fernet(Fernet.generate_key())
        with s.transaction() as c:
            c.execute("INSERT INTO member_control(name,role) VALUES('alice','admin')")
            secret=recovery.enroll_start(c,'alice',c.execute("SELECT hash FROM users WHERE name='alice'").fetchone()[0],box)
            codes=recovery.enroll_finish(c,'alice',c.execute("SELECT hash FROM users WHERE name='alice'").fetchone()[0],recovery.totp(secret,int(time.time()//30)),box)
        with patch.object(s,'MFA_BOX',box):
            self.assertEqual(self.privacy(a,'export')[0],403)
            self.assertEqual(self.privacy(a,'export',factor=codes[0])[0],200)
            self.assertEqual(self.privacy(a,'export',factor=codes[0])[0],403)
    def test_deletion_rollback(self):
        a=self.signup('alice');self.post(a,'post',title='Keep',body='Keep',topic='Growth',region='Global');
        with self.assertRaises(RuntimeError):
            with s.transaction() as c:privacy.delete(c,'alice');raise RuntimeError('synthetic rollback')
        self.assertEqual(json.loads(self.req('/api/state',cookie=a)[2])['posts'][0]['title'],'Keep')

if __name__=='__main__':unittest.main()
