"""Account security primitives for MacroScope's single-replica staging service."""
import hashlib
import hmac
import logging
import re
import secrets
import threading
import time

ROUNDS = 600_000
PREFIX = 'sha256:'
TOKEN_RE = re.compile(r'[A-Za-z0-9_-]{43}\Z')


def digest(token):
    return PREFIX + hashlib.sha256(token.encode('ascii')).hexdigest()


def session_key(token):
    return digest(token) if isinstance(token, str) and TOKEN_RE.fullmatch(token) else ''


def migrate(c):
    # Existing opaque session cookies keep working; raw tokens are removed from active DB.
    c.execute('DELETE FROM sessions WHERE expires<=?', (time.time(),))
    for (token,) in c.execute('SELECT token FROM sessions').fetchall():
        if token.startswith(PREFIX):
            continue
        key = session_key(token)
        if key:
            c.execute('UPDATE sessions SET token=? WHERE token=?', (key, token))
        else:
            c.execute('DELETE FROM sessions WHERE token=?', (token,))


def password_record(password, salt):
    value = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), ROUNDS).hex()
    return 'pbkdf2-sha256$600000$' + value


def verify_password(password, row):
    # Unknown users still incur a hash computation. Older hashes get upgraded on login.
    if row is None:
        password_record(password, '00' * 16)
        return False
    stored = row['hash']
    if stored.startswith('pbkdf2-sha256$600000$'):
        expected = password_record(password, row['salt'])
    elif re.fullmatch(r'[0-9a-f]{64}', stored):
        old = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(row['salt']), 300_000).hex()
        # Equalize most of the legacy hashing cost with the new format.
        hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(row['salt']), 300_000)
        expected = old
    else:
        return False
    return hmac.compare_digest(stored, expected)


def upgrade_password(c, row, password):
    if not row['hash'].startswith('pbkdf2-sha256$600000$'):
        salt = secrets.token_hex(16)
        c.execute('UPDATE users SET salt=?,hash=? WHERE name=? AND hash=?',
                  (salt, password_record(password, salt), row['name'], row['hash']))


def new_password(value):
    if not isinstance(value, str) or not 12 <= len(value) <= 128 or value != value.strip():
        raise ValueError('Choose a password of 12–128 characters without leading or trailing spaces.')
    if value.casefold() in {'password1234', 'password12345', '123456789012', 'qwertyuiop12', 'letmein12345'}:
        raise ValueError('Choose a less common password.')
    return value


class Limits:
    """Bounded fixed-window counters, shared by threads; do not trust proxy-supplied IPs."""
    def __init__(self, capacity=10000):
        self.capacity = capacity
        self.items = {}
        self.lock = threading.Lock()

    def allow(self, key, limit, seconds):
        now = time.monotonic()
        with self.lock:
            count, expiry = self.items.get(key, (0, now+seconds))
            if expiry <= now:
                count, expiry = 0, now+seconds
            if count >= limit:
                return False
            if key not in self.items and len(self.items) >= self.capacity:
                self.items = {k:v for k,v in self.items.items() if v[1] > now}
                if len(self.items) >= self.capacity:
                    return False
            self.items[key] = (count+1, expiry)
            return True


def security_event(event):
    # No passwords, tokens, email addresses, IPs or user-supplied strings in logs.
    logging.warning('security_event=%s', event)
