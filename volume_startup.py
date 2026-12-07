"""Controlled startup for an existing, private Railway SQLite volume.

Root is permitted only for the explicitly authorised ownership bootstrap. Never
listen on the network as root. The mounted volume must have a single writer;
Railway's exclusive volume deployment supplies that prerequisite.
"""
import ctypes
import json
import os
import re
import sqlite3
import stat
import sys
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from storage_core import settings, backup_database
from backup_lifecycle import recover_interrupted, is_quarantine

UID = GID = 10001
ROOT = Path(__file__).resolve().parent
MOUNT = Path('/data')
BACKUP = re.compile(r'(?:macroscope|pre-ownership)-\d{8}T\d{12}Z\.db\Z')
REQUIRED = {'users', 'sessions', 'posts', 'comments', 'votes', 'forecasts',
            'member_control', 'mod_audit', 'archive', 'econ_observations'}


def checked(path, directory=False):
    s = path.lstat()  # Never follow a symlink or operate on an unexpected object.
    if not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)):
        raise RuntimeError('Unexpected volume object type')
    if not directory and s.st_nlink != 1:
        raise RuntimeError('Unexpected multiply-linked volume file')
    if s.st_uid not in (0, UID) or s.st_gid not in (0, GID):
        raise RuntimeError('Unexpected volume ownership')
    return s


def inventory(data):
    checked(data, True)
    db = data / 'macroscope.db'
    checked(db)
    if db.stat().st_size == 0:
        raise RuntimeError('Existing database is empty')
    backups = data / 'backups'
    checked(backups, True)
    files = [db]
    for suffix in ('-wal', '-shm', '-journal'):
        p = data / (db.name + suffix)
        if os.path.lexists(p):
            checked(p); files.append(p)
    for p in sorted(backups.iterdir()):
        if not (BACKUP.fullmatch(p.name) or is_quarantine(p.name)):
            raise RuntimeError('Unexpected backup-directory entry; inspect manually')
        checked(p); files.append(p)
    return files, [backups, data]


def verify_db(db, snapshot=False):
    # The SQLite backup API produces a standalone snapshot. Immutable read-only
    # verification is valid ONLY for that finished snapshot, never the live DB.
    if snapshot and any(os.path.lexists(str(db)+s) for s in ('-wal','-shm','-journal')):
        raise RuntimeError('Snapshot has unexpected SQLite sidecars')
    uri = db.as_uri() + ('?mode=ro&immutable=1' if snapshot else '?mode=ro')
    with closing(sqlite3.connect(uri, uri=True, timeout=10)) as c:
        if c.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise RuntimeError('Existing database failed integrity check')
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not REQUIRED <= tables:
            raise RuntimeError('Existing database is missing expected beta.2 tables')
        if not c.execute("SELECT 1 FROM member_control m JOIN users u ON u.name=m.name WHERE m.role='admin' AND m.suspended=0 LIMIT 1").fetchone():
            raise RuntimeError('No active administrator found; refusing startup')


def needs_change(path, directory=False):
    s = checked(path, directory)
    return (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) != (UID, GID, 0o700 if directory else 0o600)


def mismatch_report(files, dirs):
    # Only fixed database names and validated generated backup names are logged.
    result = []
    for p, directory in [(p, False) for p in files] + [(p, True) for p in dirs]:
        if needs_change(p, directory):
            s = checked(p, directory)
            result.append({'component': 'volume-root' if p in dirs and p == dirs[-1] else p.name,
                           'uid': s.st_uid, 'gid': s.st_gid,
                           'mode': format(stat.S_IMODE(s.st_mode), '04o'),
                           'expected_uid': UID, 'expected_gid': GID,
                           'expected_mode': '0700' if directory else '0600'})
    return result


def report_mismatches(report):
    if report:
        print('MacroScope volume mismatches:', json.dumps({'count':len(report), 'entries':report[:40]}, sort_keys=True), flush=True)


def fix(path, directory=False):
    # The service is stopped and the volume is exclusively mounted. Use an open
    # descriptor anyway, so chmod/chown cannot follow a substituted symlink.
    checked(path, directory)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if directory: flags |= os.O_DIRECTORY
    fd = os.open(path, flags)
    try:
        s = os.fstat(fd)
        if not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)) or (not directory and s.st_nlink != 1):
            raise RuntimeError('Unexpected volume object during ownership change')
        if s.st_uid not in (0, UID) or s.st_gid not in (0, GID):
            raise RuntimeError('Unexpected volume ownership during change')
        os.fchmod(fd, 0o700 if directory else 0o600)
        os.fchown(fd, UID, GID)
        os.fsync(fd)
    finally:
        os.close(fd)


def migrate(data):
    """For a stopped service on an exclusively mounted volume, as root only."""
    if os.geteuid() != 0:
        raise RuntimeError('Ownership migration requires authorised root startup')
    # Validate the live DB and administrator before any interrupted-file recovery.
    checked(data, True)
    db = data / 'macroscope.db'
    checked(db)
    if db.stat().st_size == 0:
        raise RuntimeError('Existing database is empty')
    checked(data/'backups', True)
    for suffix in ('-wal','-shm','-journal'):
        sidecar = data/(db.name+suffix)
        if os.path.lexists(sidecar): checked(sidecar)
    verify_db(db)
    recover_interrupted(data/'backups')
    files, dirs = inventory(data)
    # Back up *before* changing permissions. SQLite includes committed WAL rows.
    verify_db(db)
    files, dirs = inventory(data)  # Read-only SQLite may create/remove sidecars.
    report = mismatch_report(files, dirs)
    report_mismatches(report)
    if not report:
        print("MacroScope volume already conforms; no ownership snapshot needed", flush=True)
        return None
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    snapshot = backup_database(db, data / 'backups' / f'pre-ownership-{stamp}.db')
    verify_db(snapshot, snapshot=True)
    files, dirs = inventory(data)
    for p in files:
        if needs_change(p): fix(p)
    for p in dirs:
        if needs_change(p, True): fix(p, True)
    print('Verified pre-ownership snapshot created:', snapshot.name, flush=True)
    return snapshot


def assert_unprivileged():
    if os.getresuid() != (UID,)*3 or os.getresgid() != (GID,)*3 or os.getgroups() not in ([], [GID]):
        raise RuntimeError('Unexpected application process identity')
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    if any(int(status[k].strip(), 16) for k in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb')):
        raise RuntimeError('Application process still has Linux capabilities')


def drop_privileges():
    os.setgroups([])
    os.setresgid(GID, GID, GID)
    os.setresuid(UID, UID, UID)
    assert_unprivileged()
    enforce_no_new_privileges()


def enforce_no_new_privileges():
    # Linux PR_SET_NO_NEW_PRIVS; irreversible across exec and its descendants.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        raise RuntimeError('Cannot enforce no_new_privs')


def verify_unprivileged_volume(data):
    files, dirs = inventory(data)
    report = mismatch_report(files, dirs)
    report_mismatches(report)
    if report:
        raise RuntimeError('Volume permissions are not ready for non-root startup')
    verify_db(data / 'macroscope.db')
    # Write access without changing application rows; exercise SQLite WAL locking.
    with closing(sqlite3.connect((data/'macroscope.db').as_uri()+'?mode=rw', uri=True, timeout=10)) as c:
        c.execute('BEGIN IMMEDIATE'); c.rollback()


def main():
    os.umask(0o077)
    railway = bool(os.getenv('RAILWAY_ENVIRONMENT_ID') or os.getenv('RAILWAY_PROJECT_ID'))
    flag = os.getenv('MACROSCOPE_VOLUME_MIGRATION', '0')
    if flag not in ('0', '1'):
        raise RuntimeError('Invalid ownership migration flag')
    if os.geteuid() == 0:
        if not railway or flag != '1':
            raise RuntimeError('Root startup is forbidden without explicit Railway migration opt-in')
        if os.getenv('RAILWAY_VOLUME_MOUNT_PATH') != str(MOUNT) or MOUNT.is_symlink() or not MOUNT.is_mount():
            raise RuntimeError('Expected the real mounted /data volume')
        if os.getenv('MACROSCOPE_MODE') != 'staging' or os.getenv('MACROSCOPE_CREDENTIAL_UPGRADE') != '1' or os.getenv('MACROSCOPE_ADMIN_SETUP_KEY'):
            raise RuntimeError('Existing private staging and credential upgrade settings required; admin setup must be disabled')
        settings(ROOT)  # Validate staging password and HTTPS origin before any ownership change.
        migrate(MOUNT)
        drop_privileges()
    else:
        if flag != '0':
            raise RuntimeError('Remove the migration flag when starting directly as non-root')
        assert_unprivileged()
        enforce_no_new_privileges()
    if railway:
        if os.getenv('MACROSCOPE_MODE') != 'staging' or os.getenv('MACROSCOPE_CREDENTIAL_UPGRADE') != '1' or os.getenv('MACROSCOPE_ADMIN_SETUP_KEY'):
            raise RuntimeError('Existing private staging and credential upgrade settings required; admin setup must be disabled')
        if os.getenv('RAILWAY_VOLUME_MOUNT_PATH') != str(MOUNT) or MOUNT.is_symlink() or not MOUNT.is_mount():
            raise RuntimeError('Expected the real mounted /data volume')
        # Report the mount itself before settings() rejects an unwritable mount.
        root_report = mismatch_report([], [MOUNT])
        if root_report:
            report_mismatches(root_report)
            raise RuntimeError('Volume permissions are not ready for non-root startup')
        mode, db, _, _ = settings(ROOT)
        if mode != 'staging' or db != MOUNT/'macroscope.db':
            raise RuntimeError('Unexpected staging database path')
        verify_unprivileged_volume(MOUNT)
    # Fixed command, no arbitrary root command execution or privileged listener.
    assert_unprivileged()
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    if status['NoNewPrivs'].strip() != '1':
        raise RuntimeError('NoNewPrivs verification failed')
    print('MacroScope startup security:', json.dumps({'uid':os.getuid(),'gid':os.getgid(),
          'capabilities':{k:status[k].strip() for k in ('CapInh','CapPrm','CapEff','CapAmb')},
          'no_new_privs':1,'railway_volume_verified':railway,
          'startup_mode':'controlled-bootstrap' if flag == '1' else 'direct-nonroot'}, sort_keys=True), flush=True)
    print('MacroScope startup verified: uid=10001 gid=10001', flush=True)
    os.execv(sys.executable, [sys.executable, str(ROOT/'server.py')])


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        # No secret values, paths to private content, or raw SQLite queries in logs.
        print('MacroScope startup refused:', type(exc).__name__, file=sys.stderr, flush=True)
        if isinstance(exc, RuntimeError): print(str(exc), file=sys.stderr, flush=True)
        raise SystemExit(1)
