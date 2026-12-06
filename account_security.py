"""Credential compatibility primitives for MacroScope beta.2.
The caller must hold a write transaction for mutations; no commits or schema changes.
"""
import hashlib
import hmac
import re
import secrets
import threading
import time

LEGACY_ROUNDS = 300_000
ROUNDS = 600_000
PREFIX = 'pbkdf2-sha256$600000$'
SESSION_PREFIX = 'sha256:'
HEX = re.compile(r'[0-9a-f]{64}\Z')
SALT = re.compile(r'[0-9a-f]{32}\Z')
TOKEN = re.compile(r'[A-Za-z0-9_-]{43}\Z')


def derive(password, salt, rounds):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), bytes.fromhex(salt), rounds).hex()


def new_record(password):
    if not isinstance(password, str) or not 15 <= len(password) <= 128 or password != password.strip():
        raise ValueError('Choose 15–128 characters without surrounding spaces.')
    # A full compromised-password blocklist must be integrated before public use.
    salt = secrets.token_hex(16)
    return salt, PREFIX + derive(password, salt, ROUNDS)


def verify(password, row):
    if not isinstance(password, str) or not 1 <= len(password) <= 128:
        return False
    # Keep beta.1 whitespace handling for legacy sign-in compatibility.
    password = password.strip()
    if row is None:
        derive(password, '00'*16, ROUNDS)
        return False
    salt, stored = row['salt'], row['hash']
    if not isinstance(salt, str) or not SALT.fullmatch(salt) or not isinstance(stored, str):
        return False
    if stored.startswith(PREFIX) and HEX.fullmatch(stored[len(PREFIX):]):
        return hmac.compare_digest(stored, PREFIX + derive(password, salt, ROUNDS))
    if HEX.fullmatch(stored):
        candidate = derive(password, salt, LEGACY_ROUNDS)
        derive(password, salt, LEGACY_ROUNDS)
        return hmac.compare_digest(stored, candidate)
    return False


def authenticate(c, name, password, upgrade=False):
    row = c.execute('SELECT name,salt,hash FROM users WHERE name=?', (name,)).fetchone()
    if not verify(password, row):
        return False
    role = c.execute('SELECT suspended FROM member_control WHERE name=?', (name,)).fetchone()
    if role and role[0]:
        return False
    if upgrade and not row['hash'].startswith(PREFIX):
        salt = secrets.token_hex(16)
        record = PREFIX + derive(password.strip(), salt, ROUNDS)
        changed = c.execute('UPDATE users SET salt=?,hash=? WHERE name=? AND hash=?', (salt, record, name, row['hash']))
        if changed.rowcount != 1:
            raise RuntimeError('Concurrent credential change; retry authentication')
    return True


def token_digest(token):
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise ValueError('Invalid session token')
    return SESSION_PREFIX + hashlib.sha256(token.encode('ascii')).hexdigest()


def session_user(c, token, now=None):
    try:
        digest = token_digest(token)
    except ValueError:
        return None
    now = time.time() if now is None else now
    rows = c.execute('SELECT s.name FROM sessions s JOIN users u ON u.name=s.name LEFT JOIN member_control m ON m.name=s.name WHERE s.token IN (?,?) AND s.expires>? AND COALESCE(m.suspended,0)=0', (token, digest, now)).fetchall()
    return rows[0][0] if len(rows) == 1 else None


def migrate_sessions(c, now=None):
    """Explicit opt-in only. Abort atomically on unexpected active rows."""
    if not c.in_transaction:
        raise RuntimeError('Migration requires caller-managed write transaction')
    now = time.time() if now is None else now
    c.execute('SAVEPOINT credential_lab_migration')
    try:
        for token, in c.execute('SELECT token FROM sessions WHERE expires>?', (now,)).fetchall():
            if isinstance(token, str) and token.startswith(SESSION_PREFIX) and HEX.fullmatch(token[len(SESSION_PREFIX):]):
                continue
            c.execute('UPDATE sessions SET token=? WHERE token=?', (token_digest(token), token))
        c.execute('DELETE FROM sessions WHERE expires<=?', (now,))
    except BaseException:
        c.execute('ROLLBACK TO credential_lab_migration')
        c.execute('RELEASE credential_lab_migration')
        raise
    c.execute('RELEASE credential_lab_migration')


def revoke_all(c, name):
    return c.execute('DELETE FROM sessions WHERE name=?', (name,)).rowcount


class Limits:
    """Bounded, process-local fixed-window counters. No external IP trust."""
    def __init__(self, capacity=10000, clock=time.monotonic):
        self.capacity = capacity
        self.clock = clock
        self.items = {}
        self.lock = threading.Lock()

    def allow(self, key, limit, seconds):
        with self.lock:
            now = self.clock()
            count, expiry = self.items.get(key, (0, now+seconds))
            if expiry <= now:
                count, expiry = 0, now+seconds
            if count >= limit:
                return False
            if key not in self.items and len(self.items) >= self.capacity:
                self.items = {k:v for k,v in self.items.items() if v[1] > now}
                if len(self.items) >= self.capacity:
                    return False
            self.items[key] = count+1, expiry
            return True
