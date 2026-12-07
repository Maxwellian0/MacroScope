"""Disposable fixtures only; never point these tests at production volumes."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from unittest.mock import patch
import backup_lifecycle as b
import volume_startup as v
from test_v5_volume_migration import fixture

STAMP='20260101T010101000001Z'

@unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid()==0, 'requires Linux root disposable test runner')
class StartupHardening(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name); self.root.chmod(0o755)
        self.data=self.root/'volume'; self.db=fixture(self.data); self.backups=self.data/'backups'
    def tearDown(self): self.tmp.cleanup()
    def partial(self):return self.backups/f'macroscope-{STAMP}.db.partial'
    def test_interrupted_partial_preserved(self):
        p=self.partial();p.write_bytes(b'incomplete fixture')
        v.migrate(self.data)
        q=self.backups/('interrupted-'+p.name)
        self.assertEqual(q.read_bytes(),b'incomplete fixture');self.assertFalse(p.exists())
        self.assertEqual((q.stat().st_uid,q.stat().st_mode&0o777),(10001,0o600))
        self.assertIsNone(v.migrate(self.data))
    def test_complete_interrupted_link_pair_recovered(self):
        p=self.partial();shutil.copyfile(self.db,p); final=p.with_suffix('');os.link(p,final)
        before=final.read_bytes();v.migrate(self.data)
        self.assertFalse(p.exists());self.assertEqual(final.read_bytes(),before);self.assertEqual(final.stat().st_nlink,1)
    def test_corrupt_link_pair_refused(self):
        p=self.partial();p.write_bytes(b'invalid');final=p.with_suffix('');os.link(p,final)
        with self.assertRaisesRegex(RuntimeError,'manual review'):v.migrate(self.data)
        self.assertTrue(p.exists());self.assertTrue(final.exists());self.assertEqual(final.stat().st_nlink,2)
    def test_unrelated_link_rejected(self):
        p=self.partial();os.link(self.db,p)
        with self.assertRaisesRegex(RuntimeError,'multiply-linked'):v.migrate(self.data)
        self.assertTrue(p.exists())
    def test_unknown_entry_prevents_recovery(self):
        p=self.partial();p.write_bytes(b'fixture');(self.backups/'unexpected').touch()
        with self.assertRaisesRegex(RuntimeError,'Unexpected backup-directory'):v.migrate(self.data)
        self.assertTrue(p.exists())
    def test_partial_symlink_rejected(self):
        p=self.partial();p.symlink_to(self.db)
        with self.assertRaisesRegex(RuntimeError,'object type'):v.migrate(self.data)
        self.assertTrue(p.is_symlink())
    def test_quarantine_collision_refused(self):
        p=self.partial();p.write_bytes(b'first');q=self.backups/('interrupted-'+p.name);q.write_bytes(b'second')
        with self.assertRaisesRegex(RuntimeError,'collision'):v.migrate(self.data)
        self.assertEqual(p.read_bytes(),b'first');self.assertEqual(q.read_bytes(),b'second')
    def test_diagnostics_and_remount_repair_only_changed_objects(self):
        v.migrate(self.data);self.data.chmod(0o755)
        output=io.StringIO()
        with contextlib.redirect_stdout(output),patch.object(v,'fix',wraps=v.fix) as fix:
            snap=v.migrate(self.data)
        self.assertIsNotNone(snap);self.assertIn('volume-root',output.getvalue());self.assertIn('0755',output.getvalue())
        self.assertEqual({c.args[0] for c in fix.call_args_list},{snap,self.data})
        self.assertIsNone(v.migrate(self.data))
    def test_partial_ownership_repair_restarts(self):
        v.migrate(self.data);os.chown(self.db,0,0)
        with patch.object(v,'fix',side_effect=OSError('synthetic interruption')):
            with self.assertRaises(OSError):v.migrate(self.data)
        self.assertIsNotNone(v.migrate(self.data));self.assertIsNone(v.migrate(self.data))
    def test_root_import_scope(self):
        result=subprocess.run([sys.executable,'-c','import volume_startup,sys; assert not any(n in sys.modules for n in ("server","launch_config","account_recovery","infrastructure","uvicorn","cryptography"))'],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
    def test_structured_security_report(self):
        v.migrate(self.data)
        code='''import pathlib,os,volume_startup as v
v.drop_privileges()
os.environ.pop('RAILWAY_PROJECT_ID',None);os.environ.pop('RAILWAY_ENVIRONMENT_ID',None);os.environ['MACROSCOPE_VOLUME_MIGRATION']='0'
v.os.execv=lambda *args: None
v.main()'''
        result=subprocess.run([sys.executable,'-c',code],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)
        line=next(l for l in result.stdout.splitlines() if l.startswith('MacroScope startup security:'))
        report=json.loads(line.split(': ',1)[1]);self.assertEqual(report['uid'],10001);self.assertEqual(report['no_new_privs'],1);self.assertTrue(all(int(x,16)==0 for x in report['capabilities'].values()))

class RetentionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.folder=Path(self.tmp.name); self.now=datetime(2026,12,7,tzinfo=timezone.utc)
    def tearDown(self):self.tmp.cleanup()
    def create(self,prefix,date,seq=1):
        p=self.folder/f'{prefix}-{date}T010101{seq:06d}Z.db'
        with contextlib.closing(sqlite3.connect(p)) as c,c:c.execute('CREATE TABLE synthetic(id INTEGER)')
        p.chmod(0o600);return p
    def test_retention_default_keeps_migrations_and_quarantine(self):
        regular=[self.create('macroscope','20261207',i) for i in range(1,10)]
        migrations=[self.create('pre-ownership','20260101',i) for i in range(1,5)]
        q=self.folder/f'interrupted-macroscope-{STAMP}.db.partial';q.write_bytes(b'fixture')
        r=b.retention(self.folder,regular[-1],now=self.now)
        self.assertEqual(r['regular_pruned'],2);self.assertEqual(r['migration_eligible'],2);self.assertEqual(r['migration_pruned'],0)
        self.assertTrue(all(p.exists() for p in migrations));self.assertTrue(q.exists());self.assertTrue(regular[-1].exists())
    def test_opt_in_age_and_two_snapshot_floor(self):
        newest=self.create('macroscope','20261207');old=[self.create('pre-ownership','20260101',i) for i in range(1,4)];recent=self.create('pre-ownership','20261206')
        r=b.retention(self.folder,newest,enable_migration_prune=True,now=self.now)
        self.assertEqual(r['migration_pruned'],2);self.assertTrue(old[-1].exists());self.assertTrue(recent.exists())
    def test_opt_in_keeps_recent_snapshots(self):
        newest=self.create('macroscope','20261207');recent=[self.create('pre-ownership','20261206',i) for i in range(1,5)]
        self.assertEqual(b.retention(self.folder,newest,enable_migration_prune=True,now=self.now)['migration_pruned'],0);self.assertTrue(all(p.exists() for p in recent))
    def test_corrupt_newest_blocks_prune(self):
        p=self.folder/f'macroscope-{STAMP}.db';p.write_bytes(b'corrupt');old=self.create('pre-ownership','20250101')
        with self.assertRaisesRegex(RuntimeError,'valid current snapshot'):b.retention(self.folder,p,enable_migration_prune=True,now=self.now)
        self.assertTrue(old.exists())
    def test_never_prune_just_created_snapshot_after_clock_shift(self):
        old=self.create('macroscope','20250101');[self.create('macroscope','20261207',i) for i in range(1,9)]
        b.retention(self.folder,old,now=self.now);self.assertTrue(old.exists())

if __name__=='__main__':unittest.main()
