"""Run ONLY in a disposable network-disabled CI container, never on Railway."""
import errno
import hashlib
import os
import pathlib
import pty
import select
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from collections import Counter

from cryptography.fernet import Fernet

ROOT = pathlib.Path('/data')
DB = ROOT/'macroscope.db'
if (__name__ != '__main__' or os.getenv('MACROSCOPE_REHEARSAL') != 'synthetic-ci-only'
        or any(os.getenv(k) for k in ('RAILWAY_PROJECT_ID','RAILWAY_ENVIRONMENT_ID','RAILWAY_SERVICE_ID'))
        or (os.getuid(),os.getgid()) != (10001,10001)
        or not ROOT.is_mount() or ROOT.is_symlink() or list(ROOT.iterdir())):
    raise SystemExit('Refusing rehearsal outside an empty disposable CI volume.')

# Use installed image source, not an alternative implementation in the test mount.
sys.path.insert(0,'/app')
import server
import moderation as mod
import privacy
import account_security as sec
import account_recovery as rec
import privileged_recovery as operator
from storage_core import backup_database

os.umask(0o077)
os.environ.update({
    'MACROSCOPE_MODE':'staging',
    'MACROSCOPE_STAGING_PASSWORD':'synthetic-isolated-staging-only-12345',
    'RAILWAY_VOLUME_MOUNT_PATH':'/data',
    'MACROSCOPE_HISTORICAL_IMPORT':'0',
    'MACROSCOPE_MFA_MEMBER_ENROLLMENT':'0',
    'MACROSCOPE_PRIVILEGED_MFA_REQUIRED':'0',
    'MACROSCOPE_MFA_KEY':'',
})
assert not any(os.getenv(k) for k in ('MACROSCOPE_RESEND_API_KEY','MACROSCOPE_EMAIL_FROM','MACROSCOPE_EMAIL_TEST_RECIPIENT'))
server.DB=DB
server.init()
PASSWORDS={'owner':'synthetic-owner-password-8021',
           'reserve':'synthetic-reserve-password-8022',
           'member':'synthetic-member-password-8023'}
NEW='synthetic-recovered-password-8024'
counter=0
checks=0

def passed(label):
    global checks
    checks+=1
    print('PASS:',label,flush=True)

def connect(path=DB):
    c=sqlite3.connect(path,timeout=10)
    c.row_factory=sqlite3.Row
    return c

def hashfile(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def snapshot():
    global counter
    counter+=1
    folder=ROOT/f'recovery-privileged-ci-{counter}'
    folder.mkdir(mode=0o700)
    p=backup_database(DB,folder/'account.db')
    with closing(connect(p)) as c:
        assert c.execute('PRAGMA journal_mode=DELETE').fetchone()[0]=='delete'
        assert c.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
    return p,hashfile(p)

def state(path=DB):
    with closing(connect(path)) as c:
        return {t:Counter(map(tuple,c.execute('SELECT * FROM "'+t+'"')))
                for t in operator.PROTECTED+('sessions','account_challenges')}

def cli(operation, snap, prompts, expect=0, digest=None):
    path,expected=snap
    args=[sys.executable,'/app/privileged_recovery.py',operation,
          '--backup',str(path),'--sha256',digest or expected]
    # Real controlling terminal; getpass must disable echo, not be mocked.
    pid,fd=pty.fork()
    if pid==0:
        os.execv(sys.executable,args)
    deadline=time.monotonic()+40
    transcript=b''
    pending=b''
    reaped=False
    def read():
        nonlocal transcript,pending
        left=deadline-time.monotonic()
        if left<=0:raise AssertionError('Operator command timed out')
        if not select.select([fd],[],[],left)[0]:raise AssertionError('Operator prompt timed out')
        try: chunk=os.read(fd,65536)
        except OSError as exc:
            if exc.errno==errno.EIO:return False
            raise
        if not chunk:return False
        transcript+=chunk
        pending+=chunk
        return True
    try:
        for prompt,response,secret in prompts:
            needle=prompt.encode()
            while needle not in pending:
                if not read():raise AssertionError('Operator exited before expected prompt: '+prompt)
            pending=pending.split(needle,1)[1]
            os.write(fd,response.encode()+b'\n')
        while read():pass
        _,status=os.waitpid(pid,0)
        reaped=True
        assert os.waitstatus_to_exitcode(status)==expect,'Unexpected operator exit status'
        for _,response,secret in prompts:
            if secret and response:
                assert response.encode() not in transcript,'Secret appeared in terminal transcript'
        # Intentionally do not print the terminal transcript, even on failure.
        return transcript
    finally:
        os.close(fd)
        if not reaped:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            os.waitpid(pid,0)

def common(actor,target,approved='APPROVED'):
    return [('type APPROVED): ',approved,False),
            ('Authorising administrator username: ',actor,False),
            ('Target account username: ',target,False),
            ('Authorising administrator current password: ',PASSWORDS[actor],True)]

def provision_prompts(candidate='reserve'):
    return common('owner',candidate)+[('Candidate current password: ',PASSWORDS[candidate],True)]

def recovery_prompts(actor_code,target_code,new=NEW):
    return common('reserve','owner')+[
        ('Authorising administrator fresh factor: ',actor_code,True),
        ('Target fresh authenticator or recovery code: ',target_code,True),
        ('Target new password: ',new,True),
        ('Confirm target new password: ',new,True)]

with closing(connect()) as c, c:
    for name,pw in PASSWORDS.items():
        salt,record=sec.new_record(pw)
        c.execute('INSERT INTO users(name,salt,hash) VALUES(?,?,?)',(name,salt,record))
    c.execute("INSERT INTO member_control(name,role) VALUES('owner','admin')")
    c.execute("INSERT INTO posts(author,title,body,topic,region,created) VALUES('owner','Synthetic','Fixture','Growth','Global','2026-01-01')")
    c.executemany('INSERT INTO sessions VALUES(?,?,?)',[('fixture-one','owner',9999999999),('fixture-two','reserve',9999999999)])

pre=snapshot()
baseline=state()
# Verify the real preflight, not just a mocked denial.
res=subprocess.run([sys.executable,'/app/privileged_recovery.py','provision',
                    '--backup',str(pre[0]),'--sha256',pre[1]],
                   stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
assert res.returncode!=0 and state()==baseline
passed('Non-interactive invocation refused without mutation')
cli('provision',pre,[('type APPROVED): ','NO',False)],expect=2)
assert state()==baseline
passed('Explicit approval gate refused without mutation')
cli('provision',pre,provision_prompts(),expect=1,digest='0'*64)
assert state()==baseline
passed('Incorrect backup hash rejected by actual operator')
os.chmod(pre[0],0o644)
try:
    cli('provision',pre,provision_prompts(),expect=1)
    assert state()==baseline
finally:os.chmod(pre[0],0o600)
passed('Insecure backup permissions rejected')
# Create a protected-record difference and prove that the old snapshot is refused.
with closing(connect()) as c,c:
    c.execute("UPDATE posts SET body='Synthetic changed content'")
changed=state()
cli('provision',pre,provision_prompts(),expect=1)
assert state()==changed
passed('Stale protected-record snapshot rejected without mutation')
pre=snapshot()
cli('provision',pre,provision_prompts())
with closing(connect()) as c:
    assert operator.active_admins(c)==2
    assert mod.role(c,'reserve')=='admin'
    assert c.execute('SELECT count(*) FROM sessions').fetchone()[0]==0
    assert c.execute("SELECT count(*) FROM mod_audit WHERE action='operator_admin_provision'").fetchone()[0]==1
assert hashfile(pre[0])==pre[1]
passed('Actual CLI provisions secondary admin, revokes sessions and preserves backup')
after=state()
cli('provision',snapshot(),provision_prompts('member'),expect=1)
assert state()==after
with closing(connect()) as c:
    for action in ('suspend','demote','promote','reinstate'):
        try:mod.action(c,'reserve',{'action':action,'target':'owner','reason':'synthetic'})
        except PermissionError:pass
        else:raise AssertionError('Administrator modification permitted')
    try:privacy.delete(c,'owner')
    except PermissionError:pass
    else:raise AssertionError('Administrator deletion permitted')
    assert operator.active_admins(c)==2
passed('Third administrator and web role removal denied')

key=Fernet.generate_key()
os.environ['MACROSCOPE_MFA_KEY']=key.decode()
box=Fernet(key)
codes={}
with closing(connect()) as c,c:
    for name in ('owner','reserve'):
        credential=c.execute('SELECT hash FROM users WHERE name=?',(name,)).fetchone()[0]
        secret=rec.enroll_start(c,name,credential,box)
        codes[name]=rec.enroll_finish(c,name,credential,rec.totp(secret,int(time.time()//30)),box)
    c.executemany('INSERT INTO sessions VALUES(?,?,?)',[('fixture-three','owner',9999999999),('fixture-four','reserve',9999999999)])
    rec.configure_policy(c,box)
passed('Both synthetic admins enrolled using actual MFA primitives')
before=state()
pre_mfa=snapshot()
cli('recover-password',pre_mfa,recovery_prompts(codes['reserve'][0],'invalid-factor'),expect=1)
assert state()==before
passed('Invalid target factor denied; actor factor and protected state rolled back')
# A wrong but well-formed key must fail, without consuming recovery codes.
os.environ['MACROSCOPE_MFA_KEY']=Fernet.generate_key().decode()
try:
    cli('recover-password',pre_mfa,recovery_prompts(codes['reserve'][0],codes['owner'][0]),expect=1)
    assert state()==before
finally:os.environ['MACROSCOPE_MFA_KEY']=key.decode()
passed('Wrong shared key denied without consuming either factor')
cli('recover-password',pre_mfa,recovery_prompts(codes['reserve'][0],codes['owner'][0]))
with closing(connect()) as c:
    assert sec.verify(NEW,c.execute("SELECT * FROM users WHERE name='owner'").fetchone())
    assert not sec.verify(PASSWORDS['owner'],c.execute("SELECT * FROM users WHERE name='owner'").fetchone())
    assert c.execute('SELECT count(*) FROM sessions').fetchone()[0]==0
    assert operator.active_admins(c)==2
    assert c.execute('SELECT count(*) FROM account_mfa').fetchone()[0]==2
    assert c.execute('SELECT count(*) FROM account_recovery_codes').fetchone()[0]==14
    assert c.execute("SELECT count(*) FROM mod_audit WHERE action='operator_admin_password_recovery'").fetchone()[0]==1
    audit=str([tuple(r) for r in c.execute('SELECT * FROM mod_audit')])
    for secret in [*PASSWORDS.values(),NEW,key.decode(),*codes['owner'],*codes['reserve']]:
        assert secret not in audit
after=state()
assert after['account_mfa']==before['account_mfa']
assert after['posts']==before['posts']
assert after['member_control']==before['member_control']
assert hashfile(pre_mfa[0])==pre_mfa[1]
passed('Actual CLI recovers forgotten password, preserves MFA and content, audits and revokes sessions')

fresh=snapshot()
cli('recover-password',fresh,recovery_prompts(codes['reserve'][1],codes['owner'][0],new='synthetic-another-password-8025'),expect=1)
assert state()==after
passed('Consumed recovery code replay refused; valid peer factor preserved')
# Restore to a separate file, never overwrite even the synthetic active database.
with tempfile.TemporaryDirectory(prefix='isolated-restore-') as tmp:
    restored=pathlib.Path(tmp)/'restored.db'
    shutil.copyfile(pre_mfa[0],restored)
    assert hashfile(restored)==pre_mfa[1]
    with closing(connect(restored)) as c:
        assert c.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        assert operator.active_admins(c)==2
        assert sec.verify(PASSWORDS['owner'],c.execute("SELECT * FROM users WHERE name='owner'").fetchone())
        for env in ({},{'MACROSCOPE_MFA_KEY':Fernet.generate_key().decode()}):
            try:rec.configure(c,env)
            except ValueError:pass
            else:raise AssertionError('Restored MFA accepted missing or wrong key')
        _,restored_box=rec.configure(c,{'MACROSCOPE_MFA_KEY':key.decode()})
        assert rec.factor(c,'owner',codes['owner'][0],restored_box)
        c.rollback()
    assert state()==after
    assert hashfile(pre_mfa[0])==pre_mfa[1]
passed('Separate backup restoration works only with matching MFA key; source untouched')
assert checks==13
print('ALL 13 ISOLATED OPERATOR REHEARSAL CHECKS PASSED',flush=True)
