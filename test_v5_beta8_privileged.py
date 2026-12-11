"""Synthetic adversarial tests; no Railway connection or live credentials."""
import os
import sqlite3
import unittest
from unittest.mock import patch
from cryptography.fernet import Fernet

import account_recovery as recovery
import account_security as sec
import moderation as mod
import privacy
import privileged_recovery as operator


class OperatorTests(unittest.TestCase):
    def setUp(self):
        self.env=patch.dict(os.environ, {
            'MACROSCOPE_MFA_KEY':'',
            'MACROSCOPE_MFA_MEMBER_ENROLLMENT':'0',
            'MACROSCOPE_PRIVILEGED_MFA_REQUIRED':'0',
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.c=sqlite3.connect(':memory:')
        self.c.row_factory=sqlite3.Row
        self.addCleanup(self.c.close)
        self.c.executescript("""
            CREATE TABLE users(name TEXT PRIMARY KEY, salt TEXT NOT NULL,
                hash TEXT NOT NULL, prefs TEXT NOT NULL DEFAULT '{}');
            CREATE TABLE sessions(token TEXT PRIMARY KEY,name TEXT,expires REAL);
        """)
        mod.init(self.c)
        recovery.init(self.c)
        self.passwords={'owner':'fixture-owner-strong-password',
                        'reserve':'fixture-reserve-strong-password',
                        'member':'fixture-member-strong-password'}
        for name,pw in self.passwords.items():
            salt,record=sec.new_record(pw)
            self.c.execute('INSERT INTO users(name,salt,hash) VALUES(?,?,?)',(name,salt,record))
        self.c.execute("INSERT INTO member_control(name,role) VALUES('owner','admin')")
        self.c.commit()

    def provision(self, actor='owner', target='reserve', **kw):
        proofs=dict(actor_password=self.passwords[actor],target_proof=self.passwords[target])
        proofs.update(kw)
        operator.execute(self.c,'provision',actor,target,**proofs)

    def enroll(self, name, box):
        # Synthetic enrollment fixture through production primitive.
        import time
        row=self.c.execute('SELECT hash FROM users WHERE name=?',(name,)).fetchone()
        secret=recovery.enroll_start(self.c,name,row[0],box)
        code=recovery.totp(secret,int(time.time()//30))
        codes=recovery.enroll_finish(self.c,name,row[0],code,box)
        self.c.commit()
        return codes

    def prepare_recovery(self):
        self.provision()
        key=Fernet.generate_key()
        os.environ['MACROSCOPE_MFA_KEY']=key.decode()
        box=Fernet(key)
        return box,self.enroll('owner',box),self.enroll('reserve',box)

    def recover(self, box, owner_code, reserve_code, **kw):
        proofs=dict(actor_password=self.passwords['reserve'],
                    actor_factor=reserve_code,target_proof=owner_code,
                    new_password='fixture-new-owner-password',box=box)
        proofs.update(kw)
        operator.execute(self.c,'recover-password','reserve','owner',**proofs)

    def test_bootstrap_only_two_admins_and_revocation(self):
        self.c.executemany('INSERT INTO sessions VALUES(?,?,?)',
                           [('a','owner',9999999999),('b','reserve',9999999999)])
        self.c.commit()
        self.provision()
        self.assertEqual(operator.active_admins(self.c),2)
        self.assertEqual(self.c.execute('SELECT count(*) FROM sessions').fetchone()[0],0)
        self.assertEqual(self.c.execute("SELECT action FROM mod_audit").fetchone()[0],
                         'operator_admin_provision')
        with self.assertRaises(PermissionError):self.provision(target='member')
        self.assertEqual(operator.active_admins(self.c),2)

    def test_member_cannot_provision(self):
        with self.assertRaises(PermissionError):self.provision(actor='member')
        self.assertEqual(operator.active_admins(self.c),1)
        self.assertEqual(mod.role(self.c,'reserve'),'member')

    def test_password_proofs_and_denial_audit_no_secret(self):
        with self.assertRaises(PermissionError):self.provision(target_proof='not-the-password')
        row=tuple(self.c.execute('SELECT actor,action,target,reason FROM mod_audit').fetchone())
        self.assertEqual(row[:3],('claimed:owner','operator_admin_denied','reserve'))
        self.assertNotIn('not-the-password',str(row))
        self.assertEqual(operator.active_admins(self.c),1)

    def test_suspended_candidate_rejected(self):
        self.c.execute("INSERT INTO member_control(name,suspended) VALUES('reserve',1)")
        self.c.commit()
        with self.assertRaises(PermissionError):self.provision()
        self.assertEqual(operator.active_admins(self.c),1)

    def test_key_or_policy_cannot_fall_back_to_password_only(self):
        os.environ['MACROSCOPE_MFA_KEY']=Fernet.generate_key().decode()
        with self.assertRaises(PermissionError):self.provision()
        os.environ['MACROSCOPE_MFA_KEY']=''
        os.environ['MACROSCOPE_PRIVILEGED_MFA_REQUIRED']='1'
        with self.assertRaises(PermissionError):self.provision()
        self.assertEqual(operator.active_admins(self.c),1)

    def test_preflight_failure_aborts_before_authority_change(self):
        def deny(c):
            raise ValueError('Synthetic stale backup')
        with self.assertRaises(ValueError):self.provision(preflight=deny)
        self.assertEqual(operator.active_admins(self.c),1)
        self.assertFalse(self.c.in_transaction)

    def test_provision_after_key_requires_both_factors(self):
        key=Fernet.generate_key()
        os.environ['MACROSCOPE_MFA_KEY']=key.decode()
        box=Fernet(key)
        owner=self.enroll('owner',box)
        candidate=self.enroll('reserve',box)
        with self.assertRaises(PermissionError):
            self.provision(box=box,actor_factor=owner[0],target_factor='invalid')
        # Failed target proof must not consume actor's valid factor.
        self.provision(box=box,actor_factor=owner[0],target_factor=candidate[0])
        self.assertEqual(operator.active_admins(self.c),2)
        self.assertEqual(self.c.execute('SELECT count(*) FROM account_mfa').fetchone()[0],2)

    def test_password_recovery_keeps_mfa_revokes_sessions(self):
        box,owner,reserve=self.prepare_recovery()
        self.c.executemany('INSERT INTO sessions VALUES(?,?,?)',
                           [('a','owner',9999999999),('b','reserve',9999999999)])
        self.c.commit()
        before=self.c.execute("SELECT secret FROM account_mfa WHERE name='owner'").fetchone()[0]
        self.recover(box,owner[0],reserve[0])
        row=self.c.execute("SELECT * FROM users WHERE name='owner'").fetchone()
        self.assertTrue(sec.verify('fixture-new-owner-password',row))
        self.assertFalse(sec.verify(self.passwords['owner'],row))
        self.assertEqual(self.c.execute("SELECT secret FROM account_mfa WHERE name='owner'").fetchone()[0],before)
        self.assertEqual(self.c.execute('SELECT count(*) FROM sessions').fetchone()[0],0)
        self.assertEqual(self.c.execute("SELECT count(*) FROM account_recovery_codes WHERE name='owner'").fetchone()[0],7)
        self.assertEqual(operator.active_admins(self.c),2)
        self.assertEqual(self.c.execute("SELECT action FROM mod_audit ORDER BY id DESC").fetchone()[0],
                         'operator_admin_password_recovery')

    def test_recovery_rejects_missing_or_replayed_target_factor(self):
        box,owner,reserve=self.prepare_recovery()
        with self.assertRaises(PermissionError):self.recover(box,'',reserve[0])
        self.recover(box,owner[0],reserve[0])
        with self.assertRaises(PermissionError):
            self.recover(box,owner[0],reserve[1],new_password='another-fixture-password')

    def test_recovery_cannot_consume_last_recovery_code(self):
        box,owner,reserve=self.prepare_recovery()
        self.c.execute("DELETE FROM account_recovery_codes WHERE name='owner' AND digest<>?",
                       (recovery.digest(owner[0]),))
        self.c.commit()
        with self.assertRaises(PermissionError):self.recover(box,owner[0],reserve[0])
        self.assertEqual(self.c.execute("SELECT count(*) FROM account_recovery_codes WHERE name='owner'").fetchone()[0],1)
        self.assertEqual(self.c.execute("SELECT count(*) FROM account_recovery_codes WHERE name='reserve'").fetchone()[0],8)

    def test_operator_attempts_durably_limited(self):
        for _ in range(5):
            with self.assertRaises(PermissionError):self.provision(target_proof='wrong')
        with self.assertRaises(PermissionError):self.provision()
        self.assertEqual(operator.active_admins(self.c),1)
        self.assertEqual(self.c.execute("SELECT count(*) FROM mod_audit WHERE action='operator_admin_denied'").fetchone()[0],5)

    def test_web_cannot_modify_admin_or_create_peer(self):
        for action in ('operator_admin_provision','suspend','demote'):
            with self.assertRaises((ValueError,PermissionError)):
                mod.action(self.c,'owner',{'action':action,'target':'owner','reason':'fixture'})
        with self.assertRaises(PermissionError):privacy.delete(self.c,'owner')
        self.provision()
        for action in ('suspend','reinstate','demote','promote'):
            with self.assertRaises(PermissionError):
                mod.action(self.c,'owner',{'action':action,'target':'reserve','reason':'fixture'})
        self.assertEqual(operator.active_admins(self.c),2)

    def test_suspended_admin_role_is_protected(self):
        self.provision()
        self.c.execute("UPDATE member_control SET suspended=1 WHERE name='reserve'")
        self.c.commit()
        for action in ('suspend','reinstate','demote','promote'):
            with self.assertRaises(PermissionError):
                mod.action(self.c,'owner',{'action':action,'target':'reserve','reason':'fixture'})
        self.assertEqual(operator.active_admins(self.c),1)

    def test_missing_key_recovery_denied(self):
        self.provision()
        with self.assertRaises(PermissionError):
            self.recover(None,'unused','unused')
        self.assertEqual(operator.active_admins(self.c),2)


if __name__ == '__main__':
    unittest.main()
