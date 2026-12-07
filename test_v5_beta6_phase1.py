"""Offline Phase 1 provider, quota and account recovery tests. No real email or secrets."""
import json
import secrets
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, patch
import account_recovery as r
import account_security as sec
import moderation as mod


class RestrictedMail:
    def allows(self,email):return email=='owner@example.test'


class EmailPhase1(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'fixture.db'
        self.c=sqlite3.connect(self.path);self.c.row_factory=sqlite3.Row;self.addCleanup(self.c.close)
        self.c.executescript('CREATE TABLE users(name TEXT PRIMARY KEY,salt TEXT,hash TEXT); CREATE TABLE sessions(token TEXT PRIMARY KEY,name TEXT,expires REAL);')
        mod.init(self.c);r.init(self.c)
        self.mail=RestrictedMail();self.password=secrets.token_hex(12)
        salt,h=sec.new_record(self.password)
        self.c.execute('INSERT INTO users VALUES(?,?,?)',('fixture',salt,h));self.c.commit()
        self.config={'MACROSCOPE_MODE':'staging','MACROSCOPE_RESEND_API_KEY':'synthetic-test-key','MACROSCOPE_EMAIL_FROM':'onboarding@resend.dev','MACROSCOPE_EMAIL_TEST_RECIPIENT':'OWNER@example.test'}
    def provider(self):
        with patch.object(r.threading.Thread,'start'):return r.configure(self.c,self.config)[0]
    def action(self,action,user=None,**kw):
        with self.c:return r.handle(self.c,user,{'action':action,**kw},self.mail,None)
    def verified(self):
        self.c.execute('INSERT INTO account_emails VALUES(?,?)',('fixture','owner@example.test'));self.c.commit()
    def test_disabled_is_default(self):
        self.assertEqual(r.configure(self.c,{}),(None,None))
    def test_partial_configuration_fails_closed(self):
        for key in ('MACROSCOPE_RESEND_API_KEY','MACROSCOPE_EMAIL_FROM','MACROSCOPE_EMAIL_TEST_RECIPIENT'):
            with self.subTest(key=key):
                env=dict(self.config);env.pop(key)
                with patch.object(r.threading.Thread,'start') as start:
                    with self.assertRaises(ValueError):r.configure(self.c,env)
                    start.assert_not_called()
    def test_reject_nonstaging_sender_invalid_recipient_or_key(self):
        for key,val in [('MACROSCOPE_MODE','local'),('MACROSCOPE_EMAIL_FROM','hello@example.test'),('MACROSCOPE_EMAIL_TEST_RECIPIENT','invalid'),('MACROSCOPE_RESEND_API_KEY','bad\nheader')]:
            with self.subTest(key=key),patch.object(r.threading.Thread,'start') as start:
                with self.assertRaises(ValueError):r.configure(self.c,{**self.config,key:val})
                start.assert_not_called()
    def test_recipient_normalization_and_enqueue_boundary(self):
        m=self.provider();code=secrets.token_urlsafe(32)
        self.assertTrue(m.allows('owner@example.test'))
        self.assertFalse(m.enqueue('other@example.test','verify',code))
        self.assertFalse(m.enqueue('owner@example.test','arbitrary',code))
        self.assertFalse(m.enqueue('owner@example.test','verify','bad'))
        self.assertTrue(m.enqueue('owner@example.test','verify',code));self.assertEqual(m.jobs.qsize(),1)
    def test_bounded_queue(self):
        m=self.provider();code=secrets.token_urlsafe(32)
        for _ in range(32):self.assertTrue(m.enqueue(m.recipient,'reset',code))
        self.assertFalse(m.enqueue(m.recipient,'reset',code))
    def test_expired_or_disallowed_job_never_contacts_provider(self):
        m=self.provider();code=secrets.token_urlsafe(32)
        with patch.object(r.urllib.request,'build_opener') as open_:
            for job in [(time.monotonic()-1,m.recipient,'reset',code),(time.monotonic()+30,'other@example.test','reset',code)]:
                self.assertEqual(m.deliver(job),'discarded')
            open_.assert_not_called()
    def test_transport_fixed_endpoint_and_no_redirect(self):
        m=self.provider();code=secrets.token_urlsafe(32)
        with patch.object(r.urllib.request,'build_opener') as build:
            response=build.return_value.open.return_value.__enter__.return_value;response.status=202
            self.assertEqual(m.deliver((time.monotonic()+30,m.recipient,'verify',code)),'accepted')
            req=build.return_value.open.call_args.args[0];self.assertEqual(req.full_url,'https://api.resend.com/emails');self.assertEqual(req.get_method(),'POST')
            self.assertEqual(req.get_header('Authorization'),'Bearer synthetic-test-key')
            data=json.loads(req.data);self.assertEqual(data['to'],[m.recipient]);self.assertIn(code,data['text']);self.assertNotIn('html',data)
            self.assertEqual(build.return_value.open.call_args.kwargs['timeout'],10)
            self.assertEqual(build.call_args.args[0].proxies,{})
            self.assertIsNone(build.call_args.args[1].redirect_request(None,None,302,'',{},'https://other.example.test'))
            response.read.assert_called_once_with(4096)
            response.status=400
            with self.assertRaises(RuntimeError):m.deliver((time.monotonic()+30,m.recipient,'verify',code))
    def test_persistent_budget_and_clock_rollback(self):
        with self.c:
            for _ in range(r.MAIL_DAILY_LIMIT):self.assertTrue(r.reserve_mail(self.c,100000))
        with closing(sqlite3.connect(self.path)) as reopened, reopened:
            self.assertFalse(r.reserve_mail(reopened,100001));self.assertFalse(r.reserve_mail(reopened,99999))
            self.assertTrue(r.reserve_mail(reopened,100000+r.MAIL_WINDOW))
            self.assertEqual(reopened.execute('SELECT used FROM account_mail_budget').fetchone()[0],1)
    def test_verification_cooldown_preserves_code(self):
        _,delivery,_=self.action('verify_start','fixture',email='owner@example.test',current=self.password)
        with self.assertRaisesRegex(ValueError,'recently requested'):self.action('verify_start','fixture',email='owner@example.test',current=self.password)
        self.assertEqual(self.c.execute('SELECT used FROM account_mail_budget').fetchone()[0],1)
        self.assertEqual(self.action('verify_finish','fixture',code=delivery[2],current=self.password)[0]['message'],'Email verified.')
    def test_disallowed_verification_does_not_create_token(self):
        with self.assertRaises(ValueError):self.action('verify_start','fixture',email='other@example.test',current=self.password)
        self.assertEqual(self.c.execute('SELECT count(*) FROM account_challenges').fetchone()[0],0)
        self.assertEqual(self.c.execute('SELECT count(*) FROM account_mail_budget').fetchone()[0],0)
    def test_disallowed_and_unknown_reset_identical(self):
        with self.c:self.c.execute('INSERT INTO account_emails VALUES(?,?)',('fixture','other@example.test'))
        self.assertEqual(self.action('reset_start',name='fixture'),self.action('reset_start',name='unknown'))
        self.assertEqual(self.action('reset_start',name='fixture')[0],{'message':r.GENERIC})
        with self.assertRaisesRegex(ValueError,'Invalid or expired code'):self.action('reset_finish',name='fixture',code=secrets.token_urlsafe(32),new_password=secrets.token_hex(12))
    def test_exhausted_budget_does_not_invalidate_existing_reset(self):
        self.verified();_,delivery,_=self.action('reset_start',name='fixture')
        with self.c:
            self.c.execute('UPDATE account_mail_budget SET used=?',(r.MAIL_DAILY_LIMIT,))
            self.c.execute("UPDATE account_challenges SET expires=? WHERE purpose='reset'",(time.time()+800,))
            self.c.execute('INSERT INTO sessions VALUES(?,?,?)',('test-session','fixture',time.time()+1000))
            self.c.execute('INSERT INTO account_mfa_pending VALUES(?,?,?,?)',('fixture',b'synthetic','test',time.time()+1000))
        self.assertEqual(self.action('reset_start',name='fixture'),({'message':r.GENERIC},None,False))
        result=self.action('reset_finish',name='fixture',code=delivery[2],new_password=secrets.token_hex(12));self.assertTrue(result[2])
        for table in ('sessions','account_challenges','account_mfa_pending'):
            self.assertEqual(self.c.execute(f'SELECT count(*) FROM {table}').fetchone()[0],0)
    def test_recipient_change_invalidates_old_verification(self):
        _,delivery,_=self.action('verify_start','fixture',email='owner@example.test',current=self.password)
        with patch.object(self.mail,'allows',return_value=False):
            with self.assertRaisesRegex(ValueError,'Invalid or expired code'):self.action('verify_finish','fixture',code=delivery[2],current=self.password)
        self.assertEqual(self.c.execute('SELECT count(*) FROM account_emails').fetchone()[0],0)

if __name__=='__main__':unittest.main()
