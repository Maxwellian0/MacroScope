"""Linux ownership rehearsal: only disposable synthetic SQLite files."""
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
import volume_startup as v
import launch_config


def fixture(data):
    data.mkdir(mode=0o755, exist_ok=True)
    (data/'backups').mkdir(mode=0o700)
    db = data/'macroscope.db'
    with closing(sqlite3.connect(db)) as c, c:
        for t in sorted(v.REQUIRED - {'users', 'member_control'}):
            c.execute(f'CREATE TABLE {t}(id INTEGER PRIMARY KEY, value TEXT)')
            c.execute(f'INSERT INTO {t} VALUES(1, ?)', ('synthetic record',))
        c.execute('CREATE TABLE users(name TEXT PRIMARY KEY, hash TEXT)')
        c.execute("INSERT INTO users VALUES('synthetic_admin','synthetic hash')")
        c.execute('CREATE TABLE member_control(name TEXT PRIMARY KEY, role TEXT, suspended INTEGER)')
        c.execute("INSERT INTO member_control VALUES('synthetic_admin','admin',0)")
    db.chmod(0o600)
    return db


@unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid() == 0, 'requires disposable Linux root test environment')
class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.root.chmod(0o755)
        self.data = self.root/'volume'
        self.db = fixture(self.data)
    def tearDown(self): self.tmp.cleanup()
    def test_migration_preserves_records_and_drops_privileges(self):
        old = launch_config.backup_database(self.db)
        before = old.read_bytes()
        unrelated = self.data/'unrelated.txt'; unrelated.write_text('do not change')
        snapshot = v.migrate(self.data)
        self.assertTrue(snapshot.exists())
        self.assertEqual(old.read_bytes(), before)
        self.assertEqual(unrelated.stat().st_uid, 0)
        for p in (self.db, old, snapshot):
            self.assertEqual((p.stat().st_uid,p.stat().st_gid,stat.S_IMODE(p.stat().st_mode)), (10001,10001,0o600))
        for p in (self.data, self.data/'backups'):
            self.assertEqual((p.stat().st_uid,p.stat().st_gid,stat.S_IMODE(p.stat().st_mode)), (10001,10001,0o700))
        with closing(sqlite3.connect(snapshot)) as c:
            self.assertEqual(c.execute('SELECT role FROM member_control').fetchone(), ('admin',))
            self.assertEqual(c.execute('SELECT value FROM posts').fetchone(), ('synthetic record',))
        self.assertIsNone(v.migrate(self.data))  # restart does not create another ownership backup
        code = '''import sys, os, sqlite3, pathlib, volume_startup as v
v.drop_privileges()
p=pathlib.Path(sys.argv[1]); v.verify_unprivileged_volume(p)
with sqlite3.connect(p/'macroscope.db') as c:
    assert c.execute('SELECT role FROM member_control').fetchone()==('admin',)
    c.execute("INSERT INTO posts VALUES(2,'non-root write')")
try: os.setuid(0)
except PermissionError: pass
else: raise AssertionError('privilege regained')
assert 'NoNewPrivs:\\t1' in pathlib.Path('/proc/self/status').read_text()
print('Real non-root SQLite write and irreversible privilege drop passed')'''
        r = subprocess.run([sys.executable,'-c',code,str(self.data)],cwd=Path(__file__).parent, capture_output=True,text=True,timeout=15)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn('irreversible privilege drop passed',r.stdout)
        with closing(sqlite3.connect(self.db)) as c:self.assertEqual(c.execute('SELECT COUNT(*) FROM posts').fetchone(),(2,))
    def test_full_beta2_schema_admin_and_staging_http_after_drop(self):
        # Actual application migration and ASGI requests, but no external collector.
        # The mounted /data PID1 integration is an additional CI-only test.
        data=self.root/'app-fixture'; data.mkdir(mode=0o755)
        from test_v5_volume_container import seed_fixture
        umask=os.umask(0o077)
        try:seed_fixture(data)
        finally:os.umask(umask)
        v.migrate(data)
        code = r"""import os, sys, json, threading, pathlib
from functools import partial
import volume_startup as v
v.drop_privileges()
os.umask(0o077)
p=pathlib.Path(sys.argv[1]); v.verify_unprivileged_volume(p)
import server as s
from test_v5_volume_container import request, PASSWORD, ORIGIN, ACCOUNT_PASSWORD, TOKEN
from asgi_test_support import TestServer
s.DB=p/'macroscope.db'; s.MODE='staging'; s.STAGING_PASSWORD=PASSWORD; s.ORIGIN=ORIGIN
s.CREDENTIAL_UPGRADE=True
s.init(); s.activate_credential_upgrade()
httpd=TestServer(('127.0.0.1',0),s.Handler)
thread=threading.Thread(target=httpd.serve_forever,daemon=True); thread.start();httpd.ready()
req=partial(request,port=httpd.server_port)
try:
    assert req('/healthz',gate=False)[0]==200
    assert req('/',gate=False)[0]==401
    assert req('/api/state',gate=False)[0]==401
    status,_,raw=req('/api/state',cookie='msid='+TOKEN)
    assert status==200
    state=json.loads(raw)
    assert state['role']=='admin' and state['posts'][0]['title']=='Synthetic research'
    assert state['forecasts'][0]['probability']==65
    status,h,_=req('/api/action',body={'action':'login','name':'synthetic_admin','password':ACCOUNT_PASSWORD})
    assert status==200
    cookie=h['set-cookie'].split(';')[0]
    assert json.loads(req('/api/mod',cookie=cookie)[2])['role']=='admin'
    assert req('/api/action',cookie=cookie,body={'action':'post','title':'Non-root write','body':'Fixture','topic':'Growth','region':'Global'})[0]==200
    with s.transaction() as c:
        assert c.execute('PRAGMA integrity_check').fetchall()[0][0]=='ok'
        assert c.execute('SELECT COUNT(*) FROM account_mfa').fetchone()[0]==0
        assert c.execute('SELECT COUNT(*) FROM privacy_requests').fetchone()[0]==0
        assert c.execute('SELECT COUNT(*) FROM posts').fetchone()[0]==2
        assert c.execute('SELECT value FROM econ_observations').fetchone()[0]==1234.0
finally:
    httpd.shutdown();httpd.server_close();thread.join(timeout=5)
print('Beta.2 fixture and staging HTTP verified under non-root UID')"""
        r=subprocess.run([sys.executable,'-c',code,str(data)],cwd=Path(__file__).parent,capture_output=True,text=True,timeout=30)
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        self.assertIn('staging HTTP verified',r.stdout)
    def test_missing_database(self):
        self.db.unlink()
        with self.assertRaises(FileNotFoundError):v.migrate(self.data)
        self.assertFalse(self.db.exists())
    def test_corrupt_database(self):
        self.db.write_bytes(b'not SQLite')
        with self.assertRaises(sqlite3.DatabaseError):v.migrate(self.data)
        self.assertEqual(self.db.stat().st_uid,0)
        self.assertEqual(list((self.data/'backups').iterdir()),[])
    def test_missing_admin(self):
        with closing(sqlite3.connect(self.db)) as c,c:c.execute('DELETE FROM member_control')
        with self.assertRaisesRegex(RuntimeError,'No active administrator'):v.migrate(self.data)
        self.assertEqual(self.db.stat().st_uid,0)
    def test_wrong_schema(self):
        with closing(sqlite3.connect(self.db)) as c,c:c.execute('DROP TABLE posts')
        with self.assertRaisesRegex(RuntimeError,'missing expected'):v.migrate(self.data)
        self.assertEqual(self.db.stat().st_uid,0)
    def test_database_symlink(self):
        target=self.root/'outside'; self.db.rename(target); self.db.symlink_to(target)
        with self.assertRaisesRegex(RuntimeError,'object type'):v.migrate(self.data)
        self.assertEqual(target.stat().st_uid,0)
    def test_backup_directory_symlink(self):
        p=self.data/'backups';p.rmdir();p.symlink_to(self.root,target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError,'object type'):v.migrate(self.data)
    def test_backup_hardlink(self):
        os.link(self.db,self.data/'backups'/'macroscope-20261206T220100783639Z.db')
        with self.assertRaisesRegex(RuntimeError,'multiply-linked'):v.migrate(self.data)
        self.assertEqual(self.db.stat().st_uid,0)
    def test_unknown_backup_entry(self):
        p=self.data/'backups'/'unexpected';p.write_text('do not change')
        with self.assertRaisesRegex(RuntimeError,'Unexpected backup-directory'):v.migrate(self.data)
        self.assertEqual(p.stat().st_uid,0)
    def test_backup_failure_does_not_change_owner(self):
        from unittest.mock import patch
        with patch.object(v,'backup_database',side_effect=OSError('synthetic disk full')):
            with self.assertRaises(OSError):v.migrate(self.data)
        self.assertEqual(self.db.stat().st_uid,0)
    def test_root_without_opt_in_refuses(self):
        env={**os.environ,'MACROSCOPE_VOLUME_MIGRATION':'0'}
        p=subprocess.run([sys.executable,str(v.ROOT/'volume_startup.py')],env=env,capture_output=True,text=True,timeout=5)
        self.assertNotEqual(p.returncode,0);self.assertIn('Root startup is forbidden',p.stderr)
    def test_root_without_real_mount_refuses(self):
        env={**os.environ,'MACROSCOPE_VOLUME_MIGRATION':'1','RAILWAY_ENVIRONMENT_ID':'synthetic','RAILWAY_VOLUME_MOUNT_PATH':str(self.data)}
        p=subprocess.run([sys.executable,str(v.ROOT/'volume_startup.py')],env=env,capture_output=True,text=True,timeout=5)
        self.assertNotEqual(p.returncode,0);self.assertIn('real mounted /data',p.stderr)
    def test_committed_wal_rows_preserved(self):
        # Emulate a stopped writer whose committed WAL has not yet been checkpointed.
        code="""import sqlite3,sys,os
c=sqlite3.connect(sys.argv[1]);c.execute('PRAGMA journal_mode=WAL');c.execute('PRAGMA wal_autocheckpoint=0');c.execute("INSERT INTO posts VALUES(3,'committed WAL row')");c.commit();os._exit(0)"""
        subprocess.run([sys.executable,'-c',code,str(self.db)],check=True)
        self.assertTrue((self.data/'macroscope.db-wal').exists())
        backup=v.migrate(self.data)
        with closing(sqlite3.connect(backup)) as c:self.assertEqual(c.execute('SELECT value FROM posts WHERE id=3').fetchone(),('committed WAL row',))

if __name__=='__main__':unittest.main()
