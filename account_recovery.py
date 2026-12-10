"""Optional account verification/recovery and opt-in TOTP. All DB writes use caller transactions."""
import base64, hashlib, hmac, json, os, queue, re, secrets, sqlite3, struct, threading, time, urllib.request
from cryptography.fernet import Fernet, InvalidToken
import account_security as sec
import moderation as mod

EMAIL = re.compile(r'[A-Za-z0-9.!#$%&\'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\Z')
CODE = re.compile(r'[A-Za-z0-9_-]{43}\Z')
MFA_CODE = re.compile(r'[0-9]{6}\Z')
MAIL_DAILY_LIMIT = 20
MAIL_WINDOW = 86400
MAIL_QUEUE_AGE = 30
MAIL_COOLDOWN = 60
GENERIC = 'If an eligible verified account exists, a recovery code will be sent.'


def init(c):
    c.execute('CREATE TABLE IF NOT EXISTS account_emails(name TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS account_challenges(name TEXT, purpose TEXT, digest TEXT NOT NULL, email TEXT NOT NULL, credential TEXT NOT NULL, expires REAL NOT NULL, PRIMARY KEY(name,purpose))')
    c.execute('CREATE TABLE IF NOT EXISTS account_mfa(name TEXT PRIMARY KEY, secret BLOB NOT NULL, last_step INTEGER NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS account_mfa_pending(name TEXT PRIMARY KEY, secret BLOB NOT NULL, credential TEXT NOT NULL, expires REAL NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS account_recovery_codes(name TEXT, digest TEXT, PRIMARY KEY(name,digest))')
    # A single bounded, non-identifying quota row; persists through restarts.
    c.execute('CREATE TABLE IF NOT EXISTS account_mail_budget(id INTEGER PRIMARY KEY CHECK(id=1), started REAL NOT NULL, used INTEGER NOT NULL CHECK(used>=0))')


def email_address(value):
    if not isinstance(value,str) or len(value)>254 or not EMAIL.fullmatch(value) or '..' in value:
        raise ValueError('Enter a valid email address.')
    local,domain=value.rsplit('@',1)
    if len(local)>64 or local.startswith('.') or local.endswith('.') or any(x.startswith('-') or x.endswith('-') or len(x)>63 for x in domain.split('.')):
        raise ValueError('Enter a valid email address.')
    return value.lower()


def digest(code):
    return hashlib.sha256(code.encode('ascii')).hexdigest()


def issue(c,name,purpose,email,credential,ttl):
    code=secrets.token_urlsafe(32)
    c.execute('DELETE FROM account_challenges WHERE expires<=?',(time.time(),))
    c.execute('INSERT OR REPLACE INTO account_challenges VALUES(?,?,?,?,?,?)',(name,purpose,digest(code),email,digest(credential),time.time()+ttl))
    return code


def reserve_mail(c, now=None):
    """Charge a delivery attempt in the same write transaction as token issuance.
    One designated mailbox in this phase; no addresses or tokens in quota state.
    A backwards clock jump does not reset the budget.
    """
    now=time.time() if now is None else now
    row=c.execute('SELECT started,used FROM account_mail_budget WHERE id=1').fetchone()
    if row is None or now>=row[0]+MAIL_WINDOW:
        c.execute('INSERT INTO account_mail_budget VALUES(1,?,1) ON CONFLICT(id) DO UPDATE SET started=excluded.started,used=1',(now,))
        return True
    if row[1]>=MAIL_DAILY_LIMIT:return False
    c.execute('UPDATE account_mail_budget SET used=used+1 WHERE id=1')
    return True


def recent_challenge(c,name,purpose,credential,ttl):
    row=c.execute('SELECT credential,expires FROM account_challenges WHERE name=? AND purpose=?',(name,purpose)).fetchone()
    return bool(row and row['credential']==digest(credential) and row['expires']>time.time()+ttl-MAIL_COOLDOWN)


def challenge(c,name,purpose,code,credential):
    if not isinstance(code,str) or not CODE.fullmatch(code):raise ValueError('Invalid or expired code.')
    row=c.execute('SELECT * FROM account_challenges WHERE name=? AND purpose=?',(name,purpose)).fetchone()
    if not row or row['expires']<=time.time() or not hmac.compare_digest(row['digest'],digest(code)) or row['credential']!=digest(credential):
        raise ValueError('Invalid or expired code.')
    return row


def consume(c,name,purpose):
    c.execute('DELETE FROM account_challenges WHERE name=? AND purpose=?',(name,purpose))


def enabled(c,name):
    return c.execute('SELECT 1 FROM account_mfa WHERE name=?',(name,)).fetchone() is not None


def policy_flags(env=None):
    env=os.environ if env is None else env
    flags=[]
    for key in ('MACROSCOPE_MFA_MEMBER_ENROLLMENT','MACROSCOPE_PRIVILEGED_MFA_REQUIRED'):
        value=env.get(key,'0')
        if value not in ('0','1'):raise ValueError(key+' must be 0 or 1')
        flags.append(value=='1')
    return tuple(flags)

def enrollment_allowed(c,name):
    role=mod.role(c,name)
    return role in ('admin','moderator') or (role=='member' and policy_flags()[0])

def privileged_required(c,name):
    return policy_flags()[1] and mod.role(c,name) in ('admin','moderator')

def require_enrolled(c,name,box):
    if box is None or not enabled(c,name):
        raise PermissionError('Authenticator enrolment required for privileged access.')

def configure_policy(c,box,env=None):
    members,required=policy_flags(env)
    if (members or required) and box is None:raise ValueError('MFA policies require an encryption key')
    if required:
        rows=c.execute("SELECT u.name FROM users u JOIN member_control m ON m.name=u.name WHERE m.role IN ('admin','moderator') AND m.suspended=0").fetchall()
        for row in rows:require_enrolled(c,row[0],box)
        # Force fresh factor verification on privileged sessions after every startup.
        for row in rows:sec.revoke_all(c,row[0])

def totp(secret,step):
    key=base64.b32decode(secret,casefold=False)
    data=hmac.new(key,struct.pack('>Q',step),hashlib.sha1).digest()
    off=data[-1]&15
    return f'{(int.from_bytes(data[off:off+4],"big")&0x7fffffff)%1000000:06d}'


def match_step(secret,code,last,now=None):
    if not isinstance(code,str) or not MFA_CODE.fullmatch(code):return None
    step=int((time.time() if now is None else now)//30)
    for candidate in (step,step-1,step+1):
        if candidate>=0 and candidate>last and hmac.compare_digest(totp(secret,candidate),code):return candidate
    return None


def factor(c,name,code,box):
    row=c.execute('SELECT secret,last_step FROM account_mfa WHERE name=?',(name,)).fetchone()
    if not row:return True
    if box is None:return False
    try:secret=box.decrypt(row['secret']).decode('ascii')
    except (InvalidToken,ValueError,TypeError):return False
    step=match_step(secret,code,row['last_step'])
    if step is not None:
        return c.execute('UPDATE account_mfa SET last_step=? WHERE name=? AND last_step<?',(step,name,step)).rowcount==1
    if isinstance(code,str) and re.fullmatch(r'[0-9a-f]{32}',code):
        return c.execute('DELETE FROM account_recovery_codes WHERE name=? AND digest=?',(name,digest(code))).rowcount==1
    return False


def require_current(c,name,d,box):
    row=c.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()
    if not row or not sec.verify(d.get('current'),row) or not factor(c,name,d.get('factor'),box):
        raise PermissionError('Current password or authenticator/recovery code is incorrect.')
    return row


def enroll_start(c,name,credential,box):
    if box is None or enabled(c,name):raise ValueError('Authenticator setup unavailable or already enabled.')
    secret=base64.b32encode(secrets.token_bytes(20)).decode('ascii')
    c.execute('INSERT OR REPLACE INTO account_mfa_pending VALUES(?,?,?,?)',(name,box.encrypt(secret.encode('ascii')),digest(credential),time.time()+600))
    return secret


def enroll_finish(c,name,credential,code,box):
    if box is None or enabled(c,name):raise ValueError('Authenticator setup unavailable.')
    row=c.execute('SELECT * FROM account_mfa_pending WHERE name=?',(name,)).fetchone()
    if not row or row['expires']<=time.time() or row['credential']!=digest(credential):raise ValueError('Setup expired; start again.')
    try:secret=box.decrypt(row['secret']).decode('ascii')
    except (InvalidToken,ValueError,TypeError):raise ValueError('Setup expired; start again.') from None
    step=match_step(secret,code,-1)
    if step is None:raise ValueError('Incorrect authenticator code.')
    c.execute('INSERT INTO account_mfa VALUES(?,?,?)',(name,row['secret'],step))
    c.execute('DELETE FROM account_mfa_pending WHERE name=?',(name,))
    return rotate_codes(c,name)


def rotate_codes(c,name):
    c.execute('DELETE FROM account_recovery_codes WHERE name=?',(name,))
    codes=[secrets.token_hex(16) for _ in range(8)]
    c.executemany('INSERT INTO account_recovery_codes VALUES(?,?)',[(name,digest(code)) for code in codes])
    return codes


def status(c,name,mail,box):
    email=c.execute('SELECT email FROM account_emails WHERE name=?',(name,)).fetchone()
    return {'emailAvailable':mail is not None,'emailTestOnly':mail is not None,'email':email[0] if email else None,'mfaAvailable':box is not None,'mfaEnabled':enabled(c,name),'mfaEnrollmentAllowed':box is not None and enrollment_allowed(c,name),'mfaRequired':privileged_required(c,name),'recoveryCodes':c.execute('SELECT COUNT(*) FROM account_recovery_codes WHERE name=?',(name,)).fetchone()[0],'sessions':c.execute('SELECT COUNT(*) FROM sessions WHERE name=? AND expires>?',(name,time.time())).fetchone()[0],'emailRecoveryAllowed':mod.role(c,name)=='member' and not enabled(c,name)}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


class Resend:
    """Staging-only, single-recipient, bounded volatile delivery queue. No retries."""
    def __init__(self,key,sender,recipient):
        self.key=key;self.sender=sender;self.recipient=email_address(recipient)
        self.jobs=queue.Queue(maxsize=32)
        threading.Thread(target=self.run,daemon=True).start()
    def allows(self,email):
        return isinstance(email,str) and email==self.recipient
    def enqueue(self,email,purpose,code):
        if not self.allows(email) or purpose not in ('verify','reset') or not isinstance(code,str) or not CODE.fullmatch(code):return False
        try:self.jobs.put_nowait((time.monotonic()+MAIL_QUEUE_AGE,email,purpose,code));return True
        except queue.Full:return False
    def deliver(self,job):
        deadline,email,purpose,code=job
        if time.monotonic()>=deadline or not self.allows(email) or purpose not in ('verify','reset') or not isinstance(code,str) or not CODE.fullmatch(code):return 'discarded'
        label='email verification' if purpose=='verify' else 'password recovery'
        data={'from':self.sender,'to':[email],'subject':'MacroScope '+label,'text':f'Your MacroScope {label} code is:\n\n{code}\n\nEnter it only on the MacroScope site. Never share it. If you did not request this, ignore this email.'}
        req=urllib.request.Request('https://api.resend.com/emails',data=json.dumps(data).encode(),headers={'Authorization':'Bearer '+self.key,'Content-Type':'application/json','User-Agent':'MacroScope/0.5-beta6-phase1'},method='POST')
        # Fixed HTTPS endpoint, certificate verification, no redirects or environment proxies.
        with urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect()).open(req,timeout=10) as response:
            if not 200<=response.status<300:raise RuntimeError('Unexpected email API status')
            # Acceptance is not delivery. Never log provider body or identifiers.
            response.read(4096)
        return 'accepted'
    def run(self):
        import logging
        while True:
            job=self.jobs.get()
            try:
                outcome=self.deliver(job)
                logging.info('Transactional email outcome: %s',outcome)
            except Exception:
                logging.warning('Transactional email delivery failed; user may request another code.')
            finally:self.jobs.task_done()


def configure(c,env=None):
    env=os.environ if env is None else env
    key=env.get('MACROSCOPE_MFA_KEY','');box=Fernet(key.encode('ascii')) if key else None
    # Fail closed for existing enrolled accounts if the key is lost or changed.
    for row in c.execute('SELECT secret FROM account_mfa'):
        if box is None:raise ValueError('MFA key is required for existing enrolled accounts')
        try:box.decrypt(row[0])
        except InvalidToken:raise ValueError('MFA encryption key does not match existing records') from None
    # Validate policy before creating the provider worker. Changes roll back on failure.
    configure_policy(c,box,env)
    api=env.get('MACROSCOPE_RESEND_API_KEY','');sender=env.get('MACROSCOPE_EMAIL_FROM','');recipient=env.get('MACROSCOPE_EMAIL_TEST_RECIPIENT','')
    if not any((api,sender,recipient)):return None,box
    if not all((api,sender,recipient)):raise ValueError('Configure email API key, sender and test recipient together, or omit all three')
    if env.get('MACROSCOPE_MODE')!='staging':raise ValueError('Email delivery is restricted to private staging in this increment')
    if sender!='onboarding@resend.dev':raise ValueError('Use the restricted Resend test sender in this increment')
    if not re.fullmatch(r'[A-Za-z0-9_-]{8,512}',api):raise ValueError('Invalid email API credential format')
    recipient=email_address(recipient)
    return Resend(api,sender,recipient),box


def handle(c,user,d,mail,box):
    """Return (response, optional delivery tuple, clear cookie). Caller commits before delivery."""
    action=d['action']
    if action in ('reset_start','reset_finish'):
        if mail is None:raise ValueError('Email recovery is not configured.')
        name=d.get('name')
        if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_]{3,30}',name):raise ValueError('Invalid username.')
        row=c.execute('SELECT u.*,e.email FROM users u JOIN account_emails e ON e.name=u.name WHERE u.name=?',(name,)).fetchone()
        eligible=row is not None and mod.role(c,name)=='member' and not enabled(c,name) and mail.allows(row['email'])
        if action=='reset_start':
            delivery=None
            if eligible:
                # A blocked request leaves any previously issued code intact.
                if not recent_challenge(c,name,'reset',row['hash'],900) and reserve_mail(c):
                    code=issue(c,name,'reset',row['email'],row['hash'],900)
                    delivery=(row['email'],'reset',code)
            return {'message':GENERIC},delivery,False
        if not eligible:raise ValueError('Invalid or expired code.')
        proof=challenge(c,name,'reset',d.get('code'),row['hash'])
        if proof['email']!=row['email']:raise ValueError('Invalid or expired code.')
        salt,record=sec.new_record(d.get('new_password'))
        c.execute('UPDATE users SET salt=?,hash=? WHERE name=?',(salt,record,name))
        c.execute('DELETE FROM account_challenges WHERE name=?',(name,))
        c.execute('DELETE FROM account_mfa_pending WHERE name=?',(name,))
        sec.revoke_all(c,name)
        return {'message':'Password reset. Sign in again.'},None,True
    if not user:raise PermissionError('Sign in first.')
    if action in ('verify_start','verify_finish','mfa_start','mfa_finish','mfa_disable','mfa_rotate'):
        row=require_current(c,user,d,box)
    else:raise ValueError('Unknown security action.')
    if action=='verify_start':
        if mail is None:raise ValueError('Email verification is not configured.')
        email=email_address(d.get('email'))
        if not mail.allows(email):raise ValueError('Email delivery is restricted to the designated staging test mailbox.')
        if recent_challenge(c,user,'verify',row['hash'],1800):raise ValueError('A verification code was recently requested. Wait before requesting another.')
        if not reserve_mail(c):raise ValueError('Staging email budget reached. Try again later.')
        code=issue(c,user,'verify',email,row['hash'],1800)
        return {'message':'Verification requested. Check your inbox.'},(email,'verify',code),False
    if action=='verify_finish':
        if mail is None:raise ValueError('Email verification is not configured.')
        proof=challenge(c,user,'verify',d.get('code'),row['hash'])
        if not mail.allows(proof['email']):raise ValueError('Invalid or expired code.')
        try:c.execute('INSERT INTO account_emails VALUES(?,?) ON CONFLICT(name) DO UPDATE SET email=excluded.email',(user,proof['email']))
        except sqlite3.IntegrityError:raise ValueError('This address cannot be associated with your account.') from None
        c.execute('DELETE FROM account_challenges WHERE name=?',(user,))
        return {'message':'Email verified.'},None,False
    if action=='mfa_start':
        if not enrollment_allowed(c,user):raise PermissionError('Authenticator enrollment is not available for this account.')
        secret=enroll_start(c,user,row['hash'],box)
        return {'secret':secret,'message':'Add the setup key to your authenticator app. Use time-based, 6 digits, 30 seconds.'},None,False
    if action=='mfa_finish':
        if not enrollment_allowed(c,user):raise PermissionError('Authenticator enrollment is not available for this account.')
        codes=enroll_finish(c,user,row['hash'],d.get('code'),box)
        c.execute('DELETE FROM account_challenges WHERE name=?',(user,));sec.revoke_all(c,user)
        return {'codes':codes,'message':'Authenticator enabled. Save these one-time recovery codes before signing in again.'},None,True
    if action=='mfa_rotate':
        if not enabled(c,user):raise ValueError('Authenticator not enabled.')
        codes=rotate_codes(c,user)
        c.execute('DELETE FROM account_challenges WHERE name=?',(user,))
        sec.revoke_all(c,user)
        return {'codes':codes,'message':'Previous recovery codes are invalid. Save these securely, then sign in again.'},None,True
    if action=='mfa_disable':
        if privileged_required(c,user):raise PermissionError('Authenticator protection is mandatory for privileged accounts.')
        if not enabled(c,user):raise ValueError('Authenticator not enabled.')
        for table in ('account_mfa','account_mfa_pending','account_recovery_codes','account_challenges'):
            c.execute(f'DELETE FROM {table} WHERE name=?',(user,))
        sec.revoke_all(c,user)
        return {'message':'Authenticator disabled. Sign in again.'},None,True
