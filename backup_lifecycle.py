"""Conservative snapshot lifecycle. Recovery runs only on an exclusively mounted stopped service."""
import os
import re
import sqlite3
import stat
from contextlib import closing
from datetime import datetime, timezone, timedelta

FINAL = re.compile(r'(?:macroscope|pre-ownership)-\d{8}T\d{12}Z\.db\Z')
PARTIAL = re.compile(r'((?:macroscope|pre-ownership)-\d{8}T\d{12}Z\.db)\.partial\Z')
QUARANTINE = re.compile(r'interrupted-(?:macroscope|pre-ownership)-\d{8}T\d{12}Z\.db\.partial\Z')
UID = 10001


def is_quarantine(name):
    return bool(QUARANTINE.fullmatch(name))


def regular(path, links=(1,), owners=(0, UID), groups=(0, UID)):
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid not in owners or s.st_gid not in groups or s.st_nlink not in links:
        raise RuntimeError('Unexpected backup object type, ownership or multiply-linked file')
    return s


def standalone_ok(path):
    if any(os.path.lexists(str(path)+suffix) for suffix in ('-wal','-shm','-journal')):
        return False
    if path.stat().st_size == 0:
        return False
    try:
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1', uri=True)) as c:
            return c.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
    except sqlite3.Error:
        return False


def sync_directory(folder):
    if os.name == 'posix':
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try: os.fsync(fd)
        finally: os.close(fd)


def recover_interrupted(folder):
    """Never delete standalone partials. Validate the complete inventory before mutations.
    A completed hardlink pair is the only allowed two-link case, and only after
    verifying the published snapshot. Unknown files, sidecars and collisions fail closed.
    """
    entries = {p.name:p for p in folder.iterdir()}
    plan = []
    paired = set()
    for name,p in sorted(entries.items()):
        match = PARTIAL.fullmatch(name)
        if not match:
            if not (FINAL.fullmatch(name) or is_quarantine(name)):
                raise RuntimeError('Unexpected backup-directory entry; inspect manually')
            continue
        st = regular(p, (1,2))
        final = entries.get(match[1])
        if final is not None:
            fs = regular(final, (1,2))
            if (st.st_dev,st.st_ino)==(fs.st_dev,fs.st_ino):
                if st.st_nlink != 2 or fs.st_nlink != 2 or not standalone_ok(final):
                    raise RuntimeError('Interrupted published backup needs manual review')
                paired.add(final.name); plan.append(('unlink-redundant',p,final)); continue
        if st.st_nlink != 1:
            raise RuntimeError('Unexpected multiply-linked partial backup')
        target = folder/('interrupted-'+name)
        if os.path.lexists(target):
            raise RuntimeError('Interrupted backup quarantine collision; inspect manually')
        plan.append(('quarantine',p,target))
    for name,p in entries.items():
        if FINAL.fullmatch(name) or is_quarantine(name):
            regular(p, (2,) if name in paired else (1,))
    for action,p,target in plan:
        if action == 'unlink-redundant':
            p.unlink()  # identical verified bytes still exist under final name
        else:
            # Exclusive startup; rename never overwrites a prior quarantined snapshot.
            if os.path.lexists(target): raise RuntimeError('Interrupted backup quarantine collision')
            p.rename(target)
        sync_directory(folder)
        print('MacroScope interrupted backup recovery:', action, p.name, flush=True)
    return len(plan)


def retention(folder, newest, *, enable_migration_prune=False, now=None):
    """Run only after successful new verified regular backup, as the app user.
    Preserve latest seven regular snapshots (existing policy). Migration snapshots
    are report-only by default; opt-in keeps newest two and every snapshot <=30 days.
    Quarantined files are never automatically removed. No active DB or unknown file touched.
    """
    now = now or datetime.now(timezone.utc)
    if newest.parent != folder or not FINAL.fullmatch(newest.name) or not newest.name.startswith('macroscope-'):
        raise RuntimeError('Retention requires a newly verified regular snapshot')
    # Runtime retention also supports local development with a different UID.
    owners = (os.geteuid(),) if hasattr(os, "geteuid") else (newest.stat().st_uid,)
    groups = (os.getegid(),) if hasattr(os, "getegid") else (newest.stat().st_gid,)
    regular(newest, owners=owners, groups=groups)
    if not standalone_ok(newest): raise RuntimeError('Retention requires a valid current snapshot')
    files = [p for p in folder.iterdir() if FINAL.fullmatch(p.name)]
    for p in files: regular(p, owners=owners, groups=groups)
    regulars = sorted((p for p in files if p.name.startswith('macroscope-')),reverse=True)
    migrations = sorted((p for p in files if p.name.startswith('pre-ownership-')),reverse=True)
    old = []
    for p in migrations[2:]:
        try: stamp = datetime.strptime(p.name[len('pre-ownership-'):-3],'%Y%m%dT%H%M%S%fZ').replace(tzinfo=timezone.utc)
        except ValueError: continue
        if stamp < now-timedelta(days=30): old.append(p)
    # Newest snapshot cannot be pruned even if system clock moved backwards.
    victims = [p for p in regulars[7:] if p != newest] + (old if enable_migration_prune else [])
    for p in victims:
        regular(p, owners=owners, groups=groups)
        p.unlink()
    if victims: sync_directory(folder)
    return {'regular_pruned':sum(p.name.startswith('macroscope-') for p in victims),
            'migration_pruned':len(old) if enable_migration_prune else 0,
            'migration_eligible':len(old),'migration_total':len(migrations),
            'quarantined':sum(is_quarantine(p.name) for p in folder.iterdir())}
