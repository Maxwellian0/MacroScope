import sqlite3
import secrets
import unittest
from concurrent.futures import ThreadPoolExecutor
import account_security as sec


class CompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.c = sqlite3.connect(':memory:')
        self.c.row_factory = sqlite3.Row
        self.addCleanup(self.c.close)
        self.c.executescript('''CREATE TABLE users(name TEXT PRIMARY KEY,salt TEXT NOT NULL,hash TEXT NOT NULL,prefs TEXT NOT NULL DEFAULT '{}');
        CREATE TABLE sessions(token TEXT PRIMARY KEY,name TEXT,expires REAL);
        CREATE TABLE member_control(name TEXT PRIMARY KEY,role TEXT NOT NULL DEFAULT 'member',suspended INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE posts(id INTEGER PRIMARY KEY,author TEXT,title TEXT,body TEXT,topic TEXT,region TEXT,created TEXT,chart TEXT);
        CREATE TABLE forecasts(question TEXT,author TEXT,probability INTEGER,reasoning TEXT,updated TEXT,PRIMARY KEY(question,author));
        CREATE TABLE archive(url TEXT PRIMARY KEY,payload TEXT NOT NULL,published TEXT NOT NULL);
        ''')
        self.pw = secrets.token_hex(8)[:8]  # intentionally short legacy fixture
        self.salt = secrets.token_hex(16)
        self.old = sec.derive(self.pw,self.salt,sec.LEGACY_ROUNDS)
        self.token = secrets.token_urlsafe(32)
        self.c.execute('INSERT INTO users(name,salt,hash) VALUES(?,?,?)',('fixture',self.salt,self.old))
        self.c.execute("INSERT INTO member_control(name,role) VALUES('fixture','admin')")
        self.c.execute('INSERT INTO sessions VALUES(?,?,?)',(self.token,'fixture',1000))
        self.c.execute("INSERT INTO posts(author,title) VALUES('fixture','Sample discussion')")
        self.c.execute("INSERT INTO forecasts VALUES('uk-cpi','fixture',65,'Sample','2026-01-01')")
        self.c.execute("INSERT INTO archive VALUES('https://example.test','{}','2026-01-01')")
        self.c.commit()

    def record(self):
        return self.c.execute('SELECT hash FROM users').fetchone()[0]

    def test_compatibility_default_read_only(self):
        self.assertTrue(sec.authenticate(self.c,'fixture',self.pw))
        self.assertEqual(self.record(),self.old)
        self.assertEqual(sec.session_user(self.c,self.token,now=100),'fixture')

    def test_lazy_upgrade_preserves_short_legacy_password(self):
        with self.c:
            self.assertTrue(sec.authenticate(self.c,'fixture',' '+self.pw+' ',upgrade=True))
        self.assertTrue(self.record().startswith(sec.PREFIX))
        self.assertTrue(sec.authenticate(self.c,'fixture',self.pw))
        self.assertFalse(sec.authenticate(self.c,'fixture',self.pw+'x'))

    def test_wrong_password_no_upgrade(self):
        self.assertFalse(sec.authenticate(self.c,'fixture',self.pw+'x',upgrade=True))
        self.assertEqual(self.record(),self.old)
        self.assertFalse(sec.authenticate(self.c,'missing',self.pw,upgrade=True))

    def test_password_policy_and_random_salt(self):
        for invalid in ('too short', ' '+secrets.token_hex(16), 'x'*129, None):
            with self.assertRaises(ValueError): sec.new_record(invalid)
        pw=secrets.token_hex(16)
        a,b=sec.new_record(pw),sec.new_record(pw)
        self.assertNotEqual(a[0],b[0]);self.assertNotEqual(a[1],b[1])
        self.assertTrue(sec.verify(pw,{'salt':a[0],'hash':a[1]}))

    def test_sessions_migrate_and_preserve_role_and_content(self):
        def content():
            return {t:[tuple(r) for r in self.c.execute('SELECT * FROM '+t)] for t in ('member_control','posts','forecasts','archive')}
        before=content()
        for _ in range(2):
            with self.c:
                self.c.execute('BEGIN IMMEDIATE');sec.migrate_sessions(self.c,now=100)
        self.assertEqual(self.c.execute('SELECT token FROM sessions').fetchone()[0],sec.token_digest(self.token))
        self.assertEqual(sec.session_user(self.c,self.token,now=100),'fixture')
        self.assertEqual(content(),before)
        self.assertIsNone(sec.session_user(self.c,sec.token_digest(self.token),now=100))

    def test_malformed_active_token_aborts_atomic_migration(self):
        self.c.execute('INSERT INTO sessions VALUES(?,?,?)',('invalid','fixture',1000));self.c.commit()
        with self.c:
            self.c.execute('BEGIN IMMEDIATE')
            with self.assertRaises(ValueError):sec.migrate_sessions(self.c,now=100)
        self.assertEqual({r[0] for r in self.c.execute('SELECT token FROM sessions')},{self.token,'invalid'})

    def test_session_collision_aborts_atomic_migration(self):
        self.c.execute('INSERT INTO sessions VALUES(?,?,?)',(sec.token_digest(self.token),'fixture',1000));self.c.commit()
        self.assertIsNone(sec.session_user(self.c,self.token,now=100))
        with self.c:
            self.c.execute('BEGIN IMMEDIATE')
            with self.assertRaises(sqlite3.IntegrityError):sec.migrate_sessions(self.c,now=100)
        self.assertEqual(self.c.execute('SELECT count(*) FROM sessions').fetchone()[0],2)

    def test_expired_and_revoked_sessions(self):
        self.assertIsNone(sec.session_user(self.c,self.token,now=1000))
        with self.c: self.assertEqual(sec.revoke_all(self.c,'fixture'),1)
        self.assertIsNone(sec.session_user(self.c,self.token,now=100))

    def test_suspended_account_cannot_upgrade_or_use_session(self):
        self.c.execute("UPDATE member_control SET suspended=1 WHERE name='fixture'")
        self.assertFalse(sec.authenticate(self.c,'fixture',self.pw,upgrade=True))
        self.assertEqual(self.record(),self.old)
        self.assertIsNone(sec.session_user(self.c,self.token,now=100))

    def test_unknown_hash_rejected(self):
        self.assertFalse(sec.verify(self.pw,{'salt':self.salt,'hash':'pbkdf2-sha256$999999999$'+self.old}))
        self.assertFalse(sec.verify(self.pw,{'salt':'invalid','hash':self.old}))

    def test_upgrade_rolled_back_with_transaction(self):
        try:
            with self.c:
                self.c.execute('BEGIN IMMEDIATE')
                self.assertTrue(sec.authenticate(self.c,'fixture',self.pw,upgrade=True))
                raise RuntimeError('synthetic failure')
        except RuntimeError:pass
        self.assertEqual(self.record(),self.old)


class RateLimitTests(unittest.TestCase):
    def test_concurrent_limit(self):
        limits=sec.Limits()
        with ThreadPoolExecutor(max_workers=12) as pool:
            results=list(pool.map(lambda _:limits.allow('fixture',8,60),range(40)))
        self.assertEqual(sum(results),8)

    def test_bounded_capacity_and_expiry(self):
        now=[0]
        limits=sec.Limits(capacity=2,clock=lambda:now[0])
        self.assertTrue(limits.allow('a',1,60));self.assertFalse(limits.allow('a',1,60))
        self.assertTrue(limits.allow('b',1,60));self.assertFalse(limits.allow('c',1,60))
        now[0]=61;self.assertTrue(limits.allow('c',1,60));self.assertEqual(len(limits.items),1)

if __name__=='__main__':unittest.main(verbosity=2)
