"""Operator-only, explicitly authorised privileged account maintenance.

No HTTP endpoint, automatic invocation, MFA removal or email recovery bypass.
The caller supplies an interactive SSH terminal and an independently exported backup.
"""
import argparse
import getpass
import hashlib
import os
import re
import shutil
import sqlite3
import stat
import sys
import time
import warnings
from contextlib import closing
from pathlib import Path
from collections import Counter

from cryptography.fernet import Fernet
import account_recovery as recovery
import account_security as security
import moderation as mod

NAME = re.compile(r'[A-Za-z0-9_]{3,30}\Z')
HASH = re.compile(r'[0-9a-f]{64}\Z')
OPERATIONS = ('provision', 'recover-password')
PROTECTED = ('users', 'member_control', 'account_emails', 'account_mfa',
             'account_mfa_pending', 'account_recovery_codes', 'posts',
             'comments', 'votes', 'forecasts')


def active_admins(c):
    return c.execute("""SELECT count(*) FROM users u
        JOIN member_control m ON u.name=m.name
        WHERE m.role='admin' AND m.suspended=0""").fetchone()[0]


def require_factor(c, name, proof, box):
    if box is None or not recovery.enabled(c, name):
        raise PermissionError('Enrolled authenticator required.')
    if not recovery.factor(c, name, proof, box):
        raise PermissionError('Identity verification failed.')
    # Do not consume the final recovery code in an operator workflow.
    if isinstance(proof, str) and re.fullmatch(r'[0-9a-f]{32}', proof):
        if not c.execute('SELECT 1 FROM account_recovery_codes WHERE name=?',
                         (name,)).fetchone():
            raise PermissionError('At least one unused recovery code must remain.')


def apply(c, operation, actor, target, actor_password, target_proof,
          actor_factor=None, target_factor=None, new_password=None, box=None):
    """Must be inside caller's BEGIN IMMEDIATE and rollback on any failure."""
    if not c.in_transaction:
        raise RuntimeError('Operator write transaction required.')
    if operation not in OPERATIONS or not all(isinstance(n,str) and NAME.fullmatch(n) for n in (actor,target)) or actor == target:
        raise ValueError('Invalid operation or distinct account names required.')
    if mod.role(c, actor) != 'admin' or active_admins(c) < 1:
        raise PermissionError('Active administrator required.')
    actor_row = c.execute('SELECT * FROM users WHERE name=?', (actor,)).fetchone()
    target_row = c.execute('SELECT * FROM users WHERE name=?', (target,)).fetchone()
    if not target_row or not security.verify(actor_password, actor_row):
        raise PermissionError('Identity verification failed.')
    members, required = recovery.policy_flags()
    if operation == 'provision':
        if active_admins(c) != 1 or mod.role(c, target) != 'member':
            raise PermissionError('Only one secondary active administrator may be provisioned.')
        # Protect against a suspended or otherwise existing administrator role.
        if c.execute("SELECT count(*) FROM member_control WHERE role='admin'").fetchone()[0] != 1:
            raise PermissionError('Existing administrator inventory requires review.')
        if not security.verify(target_proof, target_row) or actor_password.strip() == target_proof.strip():
            raise PermissionError('Distinct verified account passwords required.')
        if box is None:
            # Deliberate pre-MFA bootstrap exception. Never allowed after enrolment
            # or while an MFA policy or configured key exists.
            if members or required or os.getenv('MACROSCOPE_MFA_KEY') or c.execute(
                'SELECT 1 FROM account_mfa UNION ALL SELECT 1 FROM account_mfa_pending UNION ALL SELECT 1 FROM account_recovery_codes'
            ).fetchone():
                raise PermissionError('MFA bootstrap is unavailable.')
        else:
            require_factor(c, actor, actor_factor, box)
            require_factor(c, target, target_factor, box)
        c.execute("""INSERT INTO member_control(name,role,suspended)
            VALUES(?,'admin',0) ON CONFLICT(name) DO UPDATE SET role='admin'""", (target,))
        if active_admins(c) != 2:
            raise RuntimeError('Unexpected administrator inventory.')
        mod.audit(c, actor, 'operator_admin_provision', target,
                  'Operator-assisted secondary administrator; identity proofs verified')
    else:
        # A peer cannot reset MFA, issue replacement codes or recover a target
        # that has lost every second factor. Both enrolled identities must prove
        # possession, and the peer's password must also be verified.
        if mod.role(c, target) != 'admin' or active_admins(c) != 2:
            raise PermissionError('Two active administrators required.')
        require_factor(c, actor, actor_factor, box)
        require_factor(c, target, target_proof, box)
        if not isinstance(new_password, str) or new_password.strip() == actor_password.strip() or security.verify(new_password, target_row):
            raise ValueError('Choose a distinct new password.')
        salt, record = security.new_record(new_password)
        c.execute('UPDATE users SET salt=?,hash=? WHERE name=?', (salt,record,target))
        mod.audit(c, actor, 'operator_admin_password_recovery', target,
                  'Operator-assisted password reset; both factors verified; target MFA retained')
    # Do not let old sessions or pending proofs inherit the changed authority.
    mod.invalidate_authority(c, target)
    mod.invalidate_authority(c, actor)
    if active_admins(c) < 1:
        raise RuntimeError('Last administrator protection.')


def execute(c, operation, actor, target, **proofs):
    """Serialize writes, rollback failed proofs; audit both outcome classes."""
    if c.in_transaction:
        raise RuntimeError('Fresh connection required.')
    c.execute('BEGIN IMMEDIATE')
    try:
        recent = c.execute("""SELECT count(*) FROM mod_audit
            WHERE action='operator_admin_denied'
            AND julianday(created)>=julianday('now','-15 minutes')""").fetchone()[0]
        if recent >= 5:
            raise PermissionError('Operator recovery attempts limited; retry later.')
        c.execute('SAVEPOINT privileged_operation')
        try:
            apply(c, operation, actor, target, **proofs)
        except (ValueError, PermissionError):
            c.execute('ROLLBACK TO privileged_operation')
            c.execute('RELEASE privileged_operation')
            # Failed identity names are unverified. Do not record secrets, inputs,
            # arbitrary reasons or exception detail.
            safe_actor = actor if isinstance(actor,str) and NAME.fullmatch(actor) else 'unknown'
            safe_target = target if isinstance(target,str) and NAME.fullmatch(target) else 'unknown'
            mod.audit(c, 'claimed:'+safe_actor, 'operator_admin_denied', safe_target,
                      'Operator request refused; no authority change')
            c.commit()
            raise PermissionError('Operator request refused.') from None
        c.execute('RELEASE privileged_operation')
        c.commit()
    except BaseException:
        if c.in_transaction:
            c.rollback()
        raise


def verify_backup(c, path, expected, root):
    """Read only a verified independent standalone backup, not the live DB."""
    p = Path(path)
    if not p.is_absolute() or p.parent.parent != root or not p.parent.name.startswith('recovery-privileged-') or p.name != Path(p.name).name:
        raise ValueError('Independent privileged recovery backup required.')
    if p.parent.is_symlink() or p.is_symlink() or not p.is_file():
        raise ValueError('Invalid backup path.')
    st, ds = p.stat(), p.parent.stat()
    if st.st_uid != 10001 or st.st_gid != 10001 or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600 or ds.st_uid != 10001 or stat.S_IMODE(ds.st_mode) != 0o700:
        raise ValueError('Unexpected backup permissions.')
    if not 0 <= time.time()-st.st_mtime <= 3600:
        raise ValueError('Fresh independent backup required.')
    if any(os.path.lexists(str(p)+s) for s in ('-wal','-shm','-journal')):
        raise ValueError('Standalone backup required.')
    with open(p,'rb') as f:
        if not HASH.fullmatch(expected) or hashlib.file_digest(f,'sha256').hexdigest() != expected:
            raise ValueError('Backup hash mismatch.')
    with closing(sqlite3.connect(p.as_uri()+'?mode=ro&immutable=1',uri=True)) as snap:
        if snap.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise ValueError('Backup integrity check failed.')
        for name in PROTECTED:
            query = 'SELECT * FROM "'+name+'"'
            if Counter(map(tuple,c.execute(query))) != Counter(snap.execute(query)):
                raise ValueError('Fresh backup no longer matches protected records.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=OPERATIONS)
    parser.add_argument('--backup', required=True)
    parser.add_argument('--sha256', required=True)
    args = parser.parse_args()
    root = Path('/data')
    db = root/'macroscope.db'
    if (os.getuid(),os.getgid()) != (10001,10001) or not root.is_mount() or root.is_symlink() or os.getenv('RAILWAY_VOLUME_MOUNT_PATH') != '/data' or os.getenv('MACROSCOPE_MODE') != 'staging' or not os.getenv('MACROSCOPE_STAGING_PASSWORD') or os.getenv('MACROSCOPE_HISTORICAL_IMPORT','0') != '0' or not (sys.stdin.isatty() and sys.stderr.isatty()):
        parser.error('Only an interactive authorised staging volume session is supported.')
    if not db.is_file() or db.is_symlink() or shutil.disk_usage(root).free < 328*1048576:
        parser.error('Database or storage preflight failed.')
    if input('Confirm independent encrypted export and explicit approval (type APPROVED): ') != 'APPROVED':
        parser.error('Explicit confirmation required.')
    actor = input('Authorising administrator username: ').strip()
    target = input('Target account username: ').strip()
    key = os.getenv('MACROSCOPE_MFA_KEY','')
    box = Fernet(key.encode('ascii')) if key else None
    # Fail closed rather than allow getpass to fall back to echoed stdin.
    with warnings.catch_warnings():
        warnings.simplefilter('error',getpass.GetPassWarning)
        actor_password = getpass.getpass('Authorising administrator current password: ')
        actor_factor = getpass.getpass('Authorising administrator fresh factor: ') if box else None
        if args.operation == 'provision':
            target_proof = getpass.getpass('Candidate current password: ')
            target_factor = getpass.getpass('Candidate fresh factor: ') if box else None
            new_password = None
        else:
            target_proof = getpass.getpass('Target fresh authenticator or recovery code: ')
            target_factor = None
            new_password = getpass.getpass('Target new password: ')
            if new_password != getpass.getpass('Confirm target new password: '):
                parser.error('New passwords differ.')
    try:
        with closing(sqlite3.connect(db.as_uri()+'?mode=rw',uri=True,timeout=10)) as c:
            c.row_factory = sqlite3.Row
            # Backup comparison and mutation must share the same write lock.
            c.execute('BEGIN IMMEDIATE')
            try:
                verify_backup(c,args.backup,args.sha256,root)
                # Hold the lock: use a savepoint for failed proof audit and commit.
                recent = c.execute("""SELECT count(*) FROM mod_audit WHERE
                    action='operator_admin_denied' AND julianday(created)>=julianday('now','-15 minutes')""").fetchone()[0]
                if recent >= 5:
                    raise PermissionError('Operator attempts limited.')
                c.execute('SAVEPOINT privileged_operation')
                try:
                    apply(c,args.operation,actor,target,actor_password,target_proof,
                          actor_factor,target_factor,new_password,box)
                except (ValueError,PermissionError):
                    c.execute('ROLLBACK TO privileged_operation')
                    c.execute('RELEASE privileged_operation')
                    safe_actor=actor if NAME.fullmatch(actor) else 'unknown'
                    safe_target=target if NAME.fullmatch(target) else 'unknown'
                    mod.audit(c,'claimed:'+safe_actor,'operator_admin_denied',safe_target,
                              'Operator request refused; no authority change')
                    c.commit()
                    raise PermissionError('Operator request refused.') from None
                c.execute('RELEASE privileged_operation')
                c.commit()
            except BaseException:
                if c.in_transaction:
                    c.rollback()
                raise
    except (ValueError, PermissionError, sqlite3.Error, OSError):
        parser.exit(1,'Operator request refused; inspect non-sensitive audit status before retrying.\n')
    print('Authorised operation complete. Reauthenticate and verify a fresh encrypted backup.')


if __name__ == '__main__':
    main()
