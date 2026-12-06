"""HTTP regression tests on disposable databases; never operate on live records."""
import json
import secrets
import time
import unittest
from contextlib import closing
from unittest.mock import patch
import server as s
import account_security as sec
from launch_config import backup_database
from test_v5_staging import StagingTests

class Beta2Tests(StagingTests):
    def setUp(self):
        super().setUp()
        self.pw=secrets.token_hex(10)
        self.new=secrets.token_hex(12)
    def act(self,action,cookie=None,**data):
        return self.req('/api/action',{'action':action,**data},cookie=cookie)
    def signup(self,name='fixture'):
        status,h,_=self.act('signup',name=name,password=self.pw)
        self.assertEqual(status,200);return h['Set-Cookie'].split(';')[0]
    def state(self,cookie):
        return json.loads(self.req('/api/state',cookie=cookie)[2])
    def record(self,name='fixture'):
        with s.transaction() as c:return c.execute('SELECT hash FROM users WHERE name=?',(name,)).fetchone()[0]
    def test_flag_off_legacy_writes_and_compatible_reader(self):
        with patch.object(s,'CREDENTIAL_UPGRADE',False):
            cookie=self.signup();self.assertFalse(self.record().startswith(sec.PREFIX))
            self.assertEqual(self.state(cookie)['user'],'fixture')
            s.activate_credential_upgrade()
            self.assertFalse((s.DB.parent/'backups').exists())
            with s.transaction() as c:self.assertEqual(c.execute('SELECT token FROM sessions').fetchone()[0],cookie[5:])
    def test_upgrade_preserves_admin_content_and_old_cookie(self):
        with patch.object(s,'CREDENTIAL_UPGRADE',False):
            cookie=self.signup();old=self.record()
            with s.transaction() as c:
                c.execute("INSERT INTO member_control(name,role) VALUES('fixture','admin')")
            self.assertEqual(self.act('post',cookie,title='Research',body='Synthetic',topic='Growth',region='Global')[0],200)
            self.assertEqual(self.act('forecast',cookie,question='uk-cpi',probability=65,reasoning='Synthetic')[0],200)
        with patch.object(s,'CREDENTIAL_UPGRADE',True):
            s.activate_credential_upgrade()
            self.assertTrue(list((s.DB.parent/'backups').glob('*.db')))
            with s.transaction() as c:self.assertEqual(c.execute('SELECT token FROM sessions').fetchone()[0],sec.token_digest(cookie[5:]))
            self.assertEqual(self.state(cookie)['role'],'admin')
            self.assertEqual(self.act('login',name='fixture',password='wrong')[0],401)
            self.assertEqual(self.record(),old)
            status,h,_=self.act('login',cookie,name='fixture',password=self.pw)
            self.assertEqual(status,200);new_cookie=h['Set-Cookie'].split(';')[0]
            self.assertTrue(self.record().startswith(sec.PREFIX));self.assertIsNone(self.state(cookie)['user'])
            self.assertEqual(self.state(new_cookie)['posts'][0]['title'],'Research')
            self.assertEqual(self.state(new_cookie)['forecasts'][0]['probability'],65)
            self.assertEqual(json.loads(self.req('/api/mod',cookie=new_cookie)[2])['role'],'admin')
        with patch.object(s,'CREDENTIAL_UPGRADE',False):
            self.assertEqual(self.state(new_cookie)['role'],'admin')
            self.assertEqual(self.act('login',name='fixture',password=self.pw)[0],200)
            self.assertTrue(self.record().startswith(sec.PREFIX))
    def test_password_change_and_global_logout(self):
        with patch.object(s,'CREDENTIAL_UPGRADE',True):
            self.assertEqual(self.act('signup',name='fixture',password='short')[0],400)
            c1=self.signup();status,h,_=self.act('login',name='fixture',password=self.pw)
            self.assertEqual(status,200);c2=h['Set-Cookie'].split(';')[0]
            self.assertEqual(self.act('change_password',c1,current='wrong',new_password=self.new)[0],401)
            self.assertEqual(self.act('change_password',c1,current=self.pw,new_password=self.new)[0],200)
            self.assertIsNone(self.state(c1)['user']);self.assertIsNone(self.state(c2)['user'])
            self.assertEqual(self.act('login',name='fixture',password=self.pw)[0],401)
            status,h,_=self.act('login',name='fixture',password=self.new);self.assertEqual(status,200)
            c3=h['Set-Cookie'].split(';')[0]
            self.assertEqual(self.act('logout_all',c3)[0],200);self.assertIsNone(self.state(c3)['user'])
    def test_short_legacy_password_survives_migration(self):
        old=secrets.token_hex(4);salt=secrets.token_hex(16)
        with s.transaction() as c:c.execute('INSERT INTO users(name,salt,hash) VALUES(?,?,?)',('legacy',salt,s.password_hash(old,salt)))
        with patch.object(s,'CREDENTIAL_UPGRADE',True):
            self.assertEqual(self.act('login',name='legacy',password=old)[0],200)
            self.assertTrue(self.record('legacy').startswith(sec.PREFIX))
            self.assertEqual(self.act('login',name='legacy',password=old)[0],200)
    def test_throttle_and_route_validation(self):
        for _ in range(8):self.assertEqual(self.act('login',name='absent',password='wrong')[0],401)
        status,h,_=self.act('login',name='ABSENT',password='wrong');self.assertEqual(status,429);self.assertIn('Retry-After',h)
        cookie=self.signup()
        self.assertEqual(self.req('/api/community',{'action':'logout_all'},cookie=cookie)[0],400)
        self.assertEqual(self.state(cookie)['user'],'fixture')
        for i in range(5):self.assertEqual(self.act('post',cookie,title=str(i),body='Sample',topic='Growth',region='Global')[0],200)
        self.assertEqual(self.act('post',cookie,title='Spam',body='Sample',topic='Growth',region='Global')[0],429)
    def test_suspended_user_denied_in_both_modes(self):
        cookie=self.signup()
        with s.transaction() as c:c.execute("INSERT INTO member_control(name,suspended) VALUES('fixture',1)")
        for flag in (False,True):
            with patch.object(s,'CREDENTIAL_UPGRADE',flag):
                self.assertIsNone(self.state(cookie)['user']);self.assertEqual(self.act('login',name='fixture',password=self.pw)[0],403)
    def test_backup_failure_prevents_session_migration(self):
        with patch.object(s,'CREDENTIAL_UPGRADE',False):cookie=self.signup()
        with patch.object(s,'CREDENTIAL_UPGRADE',True),patch.object(s,'backup_database',side_effect=OSError('fixture')):
            with self.assertRaises(OSError):s.activate_credential_upgrade()
        with s.transaction() as c:self.assertEqual(c.execute('SELECT token FROM sessions').fetchone()[0],cookie[5:])
    def test_isolated_recovery_of_pre_migration_snapshot(self):
        with patch.object(s,'CREDENTIAL_UPGRADE',False):cookie=self.signup()
        with s.transaction() as c:c.execute("INSERT INTO member_control(name,role) VALUES('fixture','admin')")
        snapshot=backup_database(s.DB);restored=backup_database(snapshot,self.root/'restored.db')
        with patch.object(s,'CREDENTIAL_UPGRADE',True):
            s.activate_credential_upgrade();self.assertEqual(self.act('login',name='fixture',password=self.pw)[0],200)
        self.assertTrue(self.record().startswith(sec.PREFIX))
        with patch.object(s,'DB',restored),patch.object(s,'CREDENTIAL_UPGRADE',False):
            self.assertEqual(self.state(cookie)['role'],'admin');self.assertFalse(self.record().startswith(sec.PREFIX))
            with closing(s.conn()) as c:self.assertEqual(c.execute('PRAGMA integrity_check').fetchone()[0],'ok')
        self.assertTrue(self.record().startswith(sec.PREFIX))
    def test_security_headers(self):
        status,h,_=self.req('/');self.assertEqual(status,200)
        self.assertEqual(h['Strict-Transport-Security'],'max-age=86400');self.assertEqual(h['Permissions-Policy'],'camera=(), microphone=(), geolocation=()');self.assertNotIn('Python',h['Server'])

if __name__=='__main__':unittest.main()
