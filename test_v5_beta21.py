"""Offline HTTP regression tests with synthetic accounts and fake delivery."""
import json,time,secrets,unittest,base64
from unittest.mock import patch
from cryptography.fernet import Fernet
import account_recovery as r
import server as s
import test_v5_staging as base
class FakeMail:
    def __init__(self):self.messages=[]
    def allows(self,email):return True
    def enqueue(self,*args):self.messages.append(args);return True
class RecoveryTests(base.StagingTests):
    def setUp(self):
        super().setUp();self.mail=FakeMail();self.box=Fernet(Fernet.generate_key());self.pw=secrets.token_hex(12);self.new=secrets.token_hex(12)
        p=patch.multiple(s,MAIL=self.mail,MFA_BOX=self.box);p.start();self.addCleanup(p.stop)
    def act(self,a,cookie=None,**data):return self.req('/api/action',{'action':a,**data},cookie=cookie)
    def security(self,a,cookie=None,**data):return self.req('/api/security',{'action':a,**data},cookie=cookie)
    def signup(self,name='fixture'):
        st,h,_=self.act('signup',name=name,password=self.pw);self.assertEqual(st,200);return h['Set-Cookie'].split(';')[0]
    def login(self,password=None,**extra):return self.act('login',name='fixture',password=password or self.pw,**extra)
    def account(self,cookie):return json.loads(self.req('/api/state',cookie=cookie)[2])
    def verify_email(self,cookie,email='fixture@example.test'):
        self.assertEqual(self.security('verify_start',cookie,email=email,current=self.pw)[0],200)
        code=self.mail.messages[-1][2]
        self.assertEqual(self.security('verify_finish',cookie,code=code,current=self.pw)[0],200);return code
    def admin(self):
        cookie=self.signup()
        with s.transaction() as c:c.execute("INSERT INTO member_control(name,role) VALUES('fixture','admin')")
        return cookie
    def enroll(self,cookie):
        st,_,body=self.security('mfa_start',cookie,current=self.pw);self.assertEqual(st,200);secret=json.loads(body)['secret']
        code=r.totp(secret,int(time.time()//30))
        st,_,body=self.security('mfa_finish',cookie,current=self.pw,code=code);self.assertEqual(st,200);return secret,json.loads(body)['codes']
    def test_email_verification_single_use_and_reset(self):
        cookie=self.signup();code=self.verify_email(cookie)
        self.assertEqual(self.security('verify_finish',cookie,code=code,current=self.pw)[0],400)
        self.assertEqual(json.loads(self.req('/api/security',cookie=cookie)[2])['email'],'fixture@example.test')
        self.assertEqual(self.security('reset_start',name='fixture')[0],200);token=self.mail.messages[-1][2]
        with s.transaction() as c:self.assertNotIn(token,str([tuple(x) for x in c.execute('SELECT * FROM account_challenges')]))
        self.assertEqual(self.security('reset_finish',name='fixture',code=token,new_password='short')[0],400)
        self.assertEqual(self.security('reset_finish',name='fixture',code=token,new_password=self.new)[0],200)
        self.assertIsNone(self.account(cookie)['user']);self.assertEqual(self.login()[0],401);self.assertEqual(self.login(password=self.new)[0],200)
        self.assertEqual(self.security('reset_finish',name='fixture',code=token,new_password=self.pw)[0],400)
    def test_reset_cooldown_preserves_recent_code(self):
        cookie=self.signup();self.verify_email(cookie)
        first=self.security('reset_start',name='fixture');code=self.mail.messages[-1][2]
        again=self.security('reset_start',name='fixture')
        self.assertEqual(first[2],again[2]);self.assertEqual(len(self.mail.messages),2)
        self.assertEqual(self.security('reset_finish',name='fixture',code=code,new_password=self.new)[0],200)
    def test_reset_cooldown_allows_later_request(self):
        cookie=self.signup();self.verify_email(cookie)
        self.security('reset_start',name='fixture');first=self.mail.messages[-1][2]
        with s.transaction() as c:c.execute("UPDATE account_challenges SET expires=? WHERE purpose='reset'",(time.time()+830,))
        self.security('reset_start',name='fixture');self.assertEqual(len(self.mail.messages),3)
        self.assertNotEqual(first,self.mail.messages[-1][2])
    def test_privileged_recovery_uniform(self):
        cookie=self.admin();self.verify_email(cookie)
        results=[self.security('reset_start',name=name) for name in ('fixture','unknown')]
        self.assertEqual(results[0][2],results[1][2]);self.assertEqual(len(self.mail.messages),1)
        self.assertEqual(self.security('reset_finish',name='fixture',code=secrets.token_urlsafe(32),new_password=self.new)[0],400)
    def test_expiry_and_credential_binding(self):
        cookie=self.signup();self.security('verify_start',cookie,email='fixture@example.test',current=self.pw);code=self.mail.messages[-1][2]
        with s.transaction() as c:c.execute('UPDATE account_challenges SET expires=0')
        self.assertEqual(self.security('verify_finish',cookie,current=self.pw,code=code)[0],400)
        self.security('verify_start',cookie,email='fixture@example.test',current=self.pw);code=self.mail.messages[-1][2]
        self.assertEqual(self.act('change_password',cookie,current=self.pw,new_password=self.new)[0],200)
        st,h,_=self.login(password=self.new);self.assertEqual(st,200)
        self.assertEqual(self.security('verify_finish',h['Set-Cookie'].split(';')[0],current=self.new,code=code)[0],400)
    def test_unique_email(self):
        a=self.signup();self.verify_email(a);b=self.signup('second')
        self.security('verify_start',b,email='FIXTURE@example.test',current=self.pw)
        self.assertEqual(self.security('verify_finish',b,current=self.pw,code=self.mail.messages[-1][2])[0],400)
    def test_mfa_enrollment_login_recovery_preservation(self):
        cookie=self.admin();self.assertEqual(self.act('post',cookie,title='Synthetic',body='Sample',topic='Growth',region='Global')[0],200)
        secret,codes=self.enroll(cookie);self.assertEqual(len(codes),8);self.assertIsNone(self.account(cookie)['user'])
        with s.transaction() as c:
            row=c.execute('SELECT * FROM account_mfa').fetchone();self.assertNotIn(secret.encode(),row['secret']);self.assertEqual(self.box.decrypt(row['secret']).decode(),secret)
            self.assertNotIn(codes[0],str([tuple(x) for x in c.execute('SELECT * FROM account_recovery_codes')]))
        self.assertEqual(self.login()[0],401)
        st,h,_=self.login(factor=codes[0]);self.assertEqual(st,200);new=h['Set-Cookie'].split(';')[0]
        self.assertEqual(self.account(new)['role'],'admin');self.assertEqual(self.account(new)['posts'][0]['title'],'Synthetic')
        self.assertEqual(self.login(factor=codes[0])[0],401)
        self.assertEqual(self.act('change_password',new,current=self.pw,new_password=self.new)[0],401)
        self.assertEqual(self.security('mfa_disable',new,current=self.pw,factor=codes[1])[0],200)
        self.assertIsNone(self.account(new)['user']);self.assertEqual(self.login()[0],200)
    def test_rotation_missing_key(self):
        cookie=self.admin();_,codes=self.enroll(cookie);st,h,_=self.login(factor=codes[0]);self.assertEqual(st,200);new=h['Set-Cookie'].split(';')[0]
        st,_,b=self.security('mfa_rotate',new,current=self.pw,factor=codes[1]);self.assertEqual(st,200);new_codes=json.loads(b)['codes']
        self.assertEqual(self.login(factor=codes[2])[0],401);self.assertEqual(self.login(factor=new_codes[0])[0],200)
        with patch.object(s,'MFA_BOX',None):self.assertEqual(self.login(factor=new_codes[1])[0],401)
        with s.transaction() as c:
            with self.assertRaises(ValueError):r.configure(c,{})
            with self.assertRaises(ValueError):r.configure(c,{'MACROSCOPE_MFA_KEY':Fernet.generate_key().decode()})
    def test_disabled_provider_csrf(self):
        cookie=self.signup()
        with patch.object(s,'MAIL',None):self.assertEqual(self.security('verify_start',cookie,current=self.pw,email='fixture@example.test')[0],400)
        self.assertEqual(self.req('/api/security',{'action':'verify_start'},cookie=cookie,origin=False)[0],403)
        self.assertEqual(self.req('/api/security',auth=False)[0],401)
        self.assertEqual(self.security('mfa_start',cookie,current=self.pw)[0],403)
    def test_beta8_member_enrolment_and_challenge(self):
        with patch.dict('os.environ',{'MACROSCOPE_MFA_MEMBER_ENROLLMENT':'1'}):
            cookie=self.signup()
            status=json.loads(self.req('/api/security',cookie=cookie)[2])
            self.assertTrue(status['mfaEnrollmentAllowed'])
            secret,codes=self.enroll(cookie)
            self.assertIsNone(self.account(cookie)['user'])
            st,h,body=self.login()
            self.assertEqual(st,401);self.assertNotIn('Set-Cookie',h)
            self.assertEqual(json.loads(body)['code'],'mfa_required')
            st,h,body=self.login(password='incorrect password')
            self.assertEqual(st,401);self.assertNotIn('code',json.loads(body))
            self.assertEqual(self.login(factor='0000000')[0],401)
            st,h,_=self.login(factor=codes[0]);self.assertEqual(st,200)
            self.assertEqual(self.login(factor=codes[0])[0],401)
            self.assertEqual(self.account(h['Set-Cookie'].split(';')[0])['user'],'fixture')
    def test_beta8_mfa_policy_activation_fails_closed(self):
        cookie=self.admin()
        with s.transaction() as c:
            for env in [{'MACROSCOPE_PRIVILEGED_MFA_REQUIRED':'1'},{'MACROSCOPE_MFA_MEMBER_ENROLLMENT':'true'},{'MACROSCOPE_PRIVILEGED_MFA_REQUIRED':'1','MACROSCOPE_MFA_KEY':Fernet.generate_key().decode()}]:
                with self.assertRaises((ValueError,PermissionError)):r.configure(c,env)
        self.assertEqual(self.account(cookie)['role'],'admin')
    def test_beta8_required_privilege_blocks_unenrolled_sessions_and_login(self):
        cookie=self.admin()
        with patch.dict('os.environ',{'MACROSCOPE_PRIVILEGED_MFA_REQUIRED':'1'}):
            self.assertIsNone(self.account(cookie)['user'])
            self.assertEqual(self.req('/api/mod',cookie=cookie)[0],401)
            st,h,_=self.login();self.assertEqual(st,403);self.assertNotIn('Set-Cookie',h)
            self.assertEqual(self.req('/api/mod',{'action':'announce','body':'no','reason':'fixture'},cookie=cookie)[0],403)
    def test_beta8_required_admin_cannot_disable_or_promote_unenrolled(self):
        cookie=self.admin();_,codes=self.enroll(cookie)
        self.signup('candidate')
        with patch.dict('os.environ',{'MACROSCOPE_PRIVILEGED_MFA_REQUIRED':'1'}):
            st,h,_=self.login(factor=codes[0]);self.assertEqual(st,200);current=h['Set-Cookie'].split(';')[0]
            self.assertEqual(self.security('mfa_disable',current,current=self.pw,factor=codes[1])[0],403)
            self.assertEqual(self.req('/api/mod',{'action':'promote','target':'candidate','reason':'fixture'},cookie=current)[0],403)
            with s.transaction() as c:
                self.assertTrue(r.enabled(c,'fixture'))
                self.assertEqual(r.mod.role(c,'candidate'),'member')
                self.assertTrue(c.execute('SELECT 1 FROM account_recovery_codes WHERE digest=?',(r.digest(codes[1]),)).fetchone())
                r.configure_policy(c,self.box,{'MACROSCOPE_PRIVILEGED_MFA_REQUIRED':'1'})
            self.assertIsNone(self.account(current)['user'])
            self.assertEqual(self.login(factor=codes[1])[0],200)
    def test_beta8_rotation_revokes_all_sessions(self):
        cookie=self.admin();_,codes=self.enroll(cookie)
        st,h,_=self.login(factor=codes[0]);self.assertEqual(st,200);one=h['Set-Cookie'].split(';')[0]
        st,h,_=self.login(factor=codes[1]);self.assertEqual(st,200);two=h['Set-Cookie'].split(';')[0]
        st,h,body=self.security('mfa_rotate',one,current=self.pw,factor=codes[2])
        self.assertEqual(st,200);self.assertIn('Max-Age=0',h['Set-Cookie'])
        self.assertIsNone(self.account(one)['user']);self.assertIsNone(self.account(two)['user'])
        self.assertEqual(self.login(factor=codes[3])[0],401)
        self.assertEqual(self.login(factor=json.loads(body)['codes'][0])[0],200)
    def test_beta8_password_change_removes_pending_proofs(self):
        cookie=self.admin()
        self.assertEqual(self.security('mfa_start',cookie,current=self.pw)[0],200)
        self.assertEqual(self.security('verify_start',cookie,current=self.pw,email='fixture@example.test')[0],200)
        self.assertEqual(self.act('change_password',cookie,current=self.pw,new_password=self.new)[0],200)
        with s.transaction() as c:
            for table in ('account_mfa_pending','account_challenges','sessions'):
                self.assertEqual(c.execute('SELECT count(*) FROM '+table+' WHERE name=?',('fixture',)).fetchone()[0],0)
    def test_beta8_mfa_member_email_reset_blocked(self):
        with patch.dict('os.environ',{'MACROSCOPE_MFA_MEMBER_ENROLLMENT':'1'}):
            cookie=self.signup();self.verify_email(cookie)
            self.security('reset_start',name='fixture');old_reset=self.mail.messages[-1][2]
            self.enroll(cookie)
            before=len(self.mail.messages)
            # verify_start, reset_start and mfa_start have already exhausted
            # the account's shared start budget. Assert the real protection first.
            self.assertEqual(self.security('reset_start',name='fixture')[0],429)
            # Advance only the monotonic rate limiter, not wall time: the old
            # reset proof would otherwise expire and hide an MFA recovery bypass.
            with patch.object(s.LIMITS,'clock',return_value=s.LIMITS.clock()+901):
                protected=self.security('reset_start',name='fixture')
                unknown=self.security('reset_start',name='unknown')
                self.assertEqual(protected[0],200)
                self.assertEqual(unknown[0],200)
                self.assertEqual(protected[2],unknown[2])
                self.assertEqual(json.loads(protected[2]),{'message':r.GENERIC})
                self.assertEqual(len(self.mail.messages),before)
                self.assertEqual(self.security('reset_finish',name='fixture',code=old_reset,new_password=self.new)[0],400)
    def test_beta8_totp_replay_and_corrupted_setup(self):
        cookie=self.admin()
        st,_,body=self.security('mfa_start',cookie,current=self.pw);self.assertEqual(st,200)
        with s.transaction() as c:c.execute("UPDATE account_mfa_pending SET secret=? WHERE name='fixture'",(b'corrupt',))
        self.assertEqual(self.security('mfa_finish',cookie,current=self.pw,code='123456')[0],400)
        secret,codes=self.enroll(cookie)
        with s.transaction() as c:
            last=c.execute("SELECT last_step FROM account_mfa WHERE name='fixture'").fetchone()[0]
            self.assertFalse(r.factor(c,'fixture',r.totp(secret,last),self.box))
            with patch.object(r.time,'time',return_value=(last+1)*30):
                value=r.totp(secret,last+1)
                self.assertTrue(r.factor(c,'fixture',value,self.box))
                self.assertFalse(r.factor(c,'fixture',value,self.box))
    def test_beta8_factor_budget_shared_across_routes(self):
        cookie=self.admin();_,codes=self.enroll(cookie)
        st,h,_=self.login(factor=codes[0]);self.assertEqual(st,200);current=h['Set-Cookie'].split(';')[0]
        for _ in range(11):self.assertTrue(s.LIMITS.allow(('mfa_factor','fixture'),12,300))
        self.assertEqual(self.login(factor=codes[1])[0],429)
        self.assertEqual(self.security('mfa_rotate',current,current=self.pw,factor=codes[1])[0],429)
        self.assertEqual(self.act('change_password',current,current=self.pw,new_password=self.new,factor=codes[1])[0],429)
        self.assertEqual(self.req('/api/privacy',{'action':'export','current':self.pw,'factor':codes[1]},cookie=current)[0],429)
        with s.transaction() as c:self.assertTrue(c.execute('SELECT 1 FROM account_recovery_codes WHERE digest=?',(r.digest(codes[1]),)).fetchone())
    def test_totp_rfc_vector(self):
        secret=base64.b32encode(b'12345678901234567890').decode()
        self.assertEqual(r.totp(secret,1),'287082');self.assertEqual(r.match_step(secret,'287082',0,59),1);self.assertIsNone(r.match_step(secret,'287082',1,59))
if __name__=='__main__':unittest.main()
