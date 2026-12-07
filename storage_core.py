"""Trusted stdlib-only storage and settings helpers for bootstrap and application."""
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from backup_lifecycle import sync_directory


def settings(root, env=None):
    env = os.environ if env is None else env
    railway = bool(env.get('RAILWAY_ENVIRONMENT_ID') or env.get('RAILWAY_PROJECT_ID'))
    mode = env.get('MACROSCOPE_MODE', 'staging' if railway else 'local')
    if mode not in ('local', 'staging') or (railway and mode != 'staging'):
        raise ValueError('This release supports local and private staging only')
    mount = env.get('RAILWAY_VOLUME_MOUNT_PATH')
    if mode == 'staging':
        if railway and not mount:
            raise ValueError('Attach a Railway volume before starting')
        raw = mount or env.get('MACROSCOPE_DATA_DIR')
        if not raw or not Path(raw).is_absolute() or not Path(raw).is_dir():
            raise ValueError('Staging requires an existing absolute data directory')
        data = Path(raw).resolve()
        if not os.access(data, os.W_OK):
            raise ValueError('Data directory is not writable')
        password = env.get('MACROSCOPE_STAGING_PASSWORD', '')
        if len(password) < 24 or not password.isascii() or any(c.isspace() for c in password):
            raise ValueError('Set a random ASCII staging password of at least 24 characters (no whitespace)')
        origin = env.get('MACROSCOPE_ORIGIN', '').rstrip('/')
        u = urlsplit(origin)
        if not origin or u.scheme != 'https' or not u.hostname or u.path or u.query or u.fragment or u.username or u.password:
            raise ValueError('Set MACROSCOPE_ORIGIN to the staging HTTPS origin, without a path')
        return mode, data/'macroscope.db', password, origin
    return mode, Path(root)/'macroscope.db', '', ''


def backup_database(db, destination=None):
    """SQLite online backup API captures committed rows including WAL contents."""
    db = Path(db).resolve()
    if not db.is_file():
        raise FileNotFoundError('Database does not exist; refusing to create an empty backup')
    folder = db.parent/'backups'
    folder.mkdir(mode=0o700, exist_ok=True)
    if destination is None:
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        destination = folder/f'macroscope-{stamp}.db'
    destination = Path(destination).resolve()
    if destination == db or destination.exists():
        raise FileExistsError('Backup destination must be new and different from the source')
    temp = destination.with_name(destination.name+'.partial')
    fd = os.open(temp, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        with closing(sqlite3.connect(db.as_uri()+'?mode=ro', uri=True, timeout=10)) as src, closing(sqlite3.connect(temp)) as dst:
            src.backup(dst, pages=128, sleep=0.1)
            if dst.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                raise RuntimeError('Backup failed integrity check')
        # Persist the finished file before publishing the final name.
        with temp.open("rb") as complete:
            os.fsync(complete.fileno())
        # Hard link creates the final name without overwriting any existing backup.
        os.link(temp, destination)
        sync_directory(destination.parent)
    finally:
        temp.unlink(missing_ok=True)
        sync_directory(destination.parent)
    return destination
