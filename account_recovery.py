"""Optional account verification/recovery and opt-in TOTP. All DB writes use caller transactions."""
import base64, hashlib, hmac, json, os, queue, re, secrets, sqlite3, struct, threading, time, urllib.request
from cryptography.fernet import Fernet, InvalidToken
import account_security as sec
import moderation as mod

EMAIL = re.compile(r'[A-Za-z0-9.!#$%&\'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\Z')
CODE = re.compile(r'[A-Za-z0-9_-]{43}\Z')
MFA_CODE = re.compile(r'[0-9]{6}\Z')
GENERIC = 'If an eligible verified account exists, a recovery code will be sent.'


def init(c):
    c.execute('CREATE TABLE IF NOT EXISTS account_emails(name TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS account_challenges(name TEXT, purpose TEXT, digest TEXT NOT NULL, email TEXT NOT NULL, credential TEXT NOT NULL, expires REAL NOT NULL, PRIMARY KEY(name,purpose))')
    c.execute('CREATE TABLE IF NOT EXISTS account_mfa(name TEXT PRIMARY KEY, secret BLOB NOT NULL, last_step INTEGER NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS account_mfa_pending(name TEXT PRIMARY KEY, secret BLOB NOT NULL, credential TEXT NOT NULL, expires REAL NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS account_recovery_codes(name TEXT, digest TEXT, PRIMARY KEY(name,digest))')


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
    except (InvalidToken,ValueError):return False
    step=match_step(secret,code,row['last_step'])
    if step is not None:
        c.execute('UPDATE account_mfa SET last_step=? WHERE name=?',(step,name));return True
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
    secret=box.decrypt(row['secret']).decode('ascii')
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
    return {'emailAvailable':mail is not None,'email':email[0] if email else None,'mfaAvailable':box is not None,'mfaEnabled':enabled(c,name),'recoveryCodes':c.execute('SELECT COUNT(*) FROM account_recovery_codes WHERE name=?',(name,)).fetchone()[0],'sessions':c.execute('SELECT COUNT(*) FROM sessions WHERE name=? AND expires>?',(name,time.time())).fetchone()[0],'emailRecoveryAllowed':mod.role(c,name)=='member' and not enabled(c,name)}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


class Resend:
    """Bounded volatile queue: no plaintext code in DB or application logs. No retries."""
    def __init__(self,key,sender):
        self.key=key;self.sender=sender;self.jobs=queue.Queue(maxsize=32)
        threading.Thread(target=self.run,daemon=True).start()
    def enqueue(self,email,purpose,code):
        try:self.jobs.put_nowait((email,purpose,code));return True
        except queue.Full:return False
    def run(self):
        while True:
            email,purpose,code=self.jobs.get()
            try:
                label='email verification' if purpose=='verify' else 'password recovery'
                data={'from':self.sender,'to':[email],'subject':'MacroScope '+label,'text':f'Your MacroScope {label} code is:\n\n{code}\n\nEnter it only on the MacroScope site. Never share it. If you did not request this, ignore this email.'}
                req=urllib.request.Request('https://api.resend.com/emails',data=json.dumps(data).encode(),headers={'Authorization':'Bearer '+self.key,'Content-Type':'application/json','User-Agent':'MacroScope/0.5-beta2.1'},method='POST')
                with urllib.request.build_opener(NoRedirect()).open(req,timeout=10) as response:response.read(4096)
            except Exception:
                # Do not log addresses, codes, credentials or provider response bodies.
                import logging;logging.warning('Transactional email delivery failed; user may request another code.')
            finally:self.jobs.task_done()


def configure(c,env=None):
    env=os.environ if env is None else env
    key=env.get('MACROSCOPE_MFA_KEY','');box=Fernet(key.encode('ascii')) if key else None
    # Fail closed for existing enrolled accounts if the key is lost or changed.
    for row in c.execute('SELECT secret FROM account_mfa'):
        if box is None:raise ValueError('MFA key is required for existing enrolled accounts')
        try:box.decrypt(row[0])
        except InvalidToken:raise ValueError('MFA encryption key does not match existing records') from None
    api=env.get('MACROSCOPE_RESEND_API_KEY','');sender=env.get('MACROSCOPE_EMAIL_FROM','')
    if bool(api)!=bool(sender):raise ValueError('Configure both email API key and sender, or neither')
    if sender:email_address(sender)
    return (Resend(api,sender) if api else None),box


def handle(c,user,d,mail,box):
    """Return (response, optional delivery tuple, clear cookie). Caller commits before delivery."""
    action=d['action']
    if action in ('reset_start','reset_finish'):
        if mail is None:raise ValueError('Email recovery is not configured.')
        name=d.get('name')
        if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9_]{3,30}',name):raise ValueError('Invalid username.')
        row=c.execute('SELECT u.*,e.email FROM users u JOIN account_emails e ON e.name=u.name WHERE u.name=?',(name,)).fetchone()
        eligible=row is not None and mod.role(c,name)=='member' and not enabled(c,name)
        if action=='reset_start':
            delivery=None
            if eligible:
                # Keep a recently issued reset code valid during repeated requests.
                # Persist the cooldown in SQLite so a restart does not bypass it.
                pending=c.execute('SELECT email,credential,expires FROM account_challenges WHERE name=? AND purpose=?',(name,'reset')).fetchone()
                recent=(pending is not None and pending['email']==row['email'] and pending['credential']==digest(row['hash']) and pending['expires']>time.time()+840)
                if not recent:
                    code=issue(c,name,'reset',row['email'],row['hash'],900)
                    delivery=(row['email'],'reset',code)
            return {'message':GENERIC},delivery,False
        if not eligible:raise ValueError('Invalid or expired code.')
        proof=challenge(c,name,'reset',d.get('code'),row['hash'])
        if proof['email']!=row['email']:raise ValueError('Invalid or expired code.')
        salt,record=sec.new_record(d.get('new_password'))
        c.execute('UPDATE users SET salt=?,hash=? WHERE name=?',(salt,record,name))
        c.execute('DELETE FROM account_challenges WHERE name=?',(name,))
        sec.revoke_all(c,name)
        return {'message':'Password reset. Sign in again.'},None,True
    if not user:raise PermissionError('Sign in first.')
    if action in ('verify_start','verify_finish','mfa_start','mfa_finish','mfa_disable','mfa_rotate'):
        row=require_current(c,user,d,box)
    else:raise ValueError('Unknown security action.')
    if action=='verify_start':
        if mail is None:raise ValueError('Email verification is not configured.')
        email=email_address(d.get('email'))
        code=issue(c,user,'verify',email,row['hash'],1800)
        return {'message':'Verification requested. Check your inbox.'},(email,'verify',code),False
    if action=='verify_finish':
        if mail is None:raise ValueError('Email verification is not configured.')
        proof=challenge(c,user,'verify',d.get('code'),row['hash'])
        try:c.execute('INSERT INTO account_emails VALUES(?,?) ON CONFLICT(name) DO UPDATE SET email=excluded.email',(user,proof['email']))
        except sqlite3.IntegrityError:raise ValueError('This address cannot be associated with your account.') from None
        c.execute('DELETE FROM account_challenges WHERE name=?',(user,))
        return {'message':'Email verified.'},None,False
    if action=='mfa_start':
        if mod.role(c,user) not in ('admin','moderator'):raise PermissionError('Authenticator enrollment is limited to privileged accounts in this increment.')
        secret=enroll_start(c,user,row['hash'],box)
        return {'secret':secret,'message':'Add the setup key to your authenticator app. Use time-based, 6 digits, 30 seconds.'},None,False
    if action=='mfa_finish':
        if mod.role(c,user) not in ('admin','moderator'):raise PermissionError('Authenticator enrollment is limited to privileged accounts.')
        codes=enroll_finish(c,user,row['hash'],d.get('code'),box)
        c.execute('DELETE FROM account_challenges WHERE name=?',(user,));sec.revoke_all(c,user)
        return {'codes':codes,'message':'Authenticator enabled. Save these one-time recovery codes before signing in again.'},None,True
    if action=='mfa_rotate':
        if not enabled(c,user):raise ValueError('Authenticator not enabled.')
        return {'codes':rotate_codes(c,user),'message':'Previous recovery codes are invalid. Store these securely.'},None,False
    if action=='mfa_disable':
        if not enabled(c,user):raise ValueError('Authenticator not enabled.')
        for table in ('account_mfa','account_mfa_pending','account_recovery_codes','account_challenges'):
            c.execute(f'DELETE FROM {table} WHERE name=?',(user,))
        sec.revoke_all(c,user)
        return {'message':'Authenticator disabled. Sign in again.'},None,True
