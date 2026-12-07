"""Beta.3 staged privacy controls. Caller owns a single write transaction."""
import secrets, time, json
from datetime import datetime, timezone
import moderation as mod
import account_recovery as recovery


def init(c):
    c.execute('CREATE TABLE IF NOT EXISTS privacy_settings(name TEXT PRIMARY KEY, profile_visible INTEGER NOT NULL CHECK(profile_visible IN (0,1)))')
    c.execute('CREATE TABLE IF NOT EXISTS privacy_requests(id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, created REAL NOT NULL, UNIQUE(name,kind))')
    # Restricted restoration suppression ledger; retain until operator confirms all older backups retired.
    c.execute('CREATE TABLE IF NOT EXISTS privacy_erasures(name TEXT PRIMARY KEY, receipt TEXT UNIQUE NOT NULL, erased REAL NOT NULL)')


def rows(c,sql,args):
    return [dict(r) for r in c.execute(sql,args)]


def held(c,name):
    # A reported account, reporter, or reported/moderated contribution needs a human review.
    return bool(c.execute('''SELECT 1 FROM reports WHERE reporter=? OR (kind='user' AND target=?)
        OR (kind='post' AND target IN (SELECT CAST(id AS TEXT) FROM posts WHERE author=?))
        OR (kind='comment' AND target IN (SELECT CAST(id AS TEXT) FROM comments WHERE author=?)) LIMIT 1''',(name,)*4).fetchone() or
        c.execute('''SELECT 1 FROM mod_audit WHERE actor=? OR (action IN ('claim','suspend','reinstate','promote','demote') AND target=?)
        OR (action IN ('hide_post','restore_post','pin','unpin','lock','unlock') AND target IN (SELECT CAST(id AS TEXT) FROM posts WHERE author=?))
        OR (action IN ('hide_comment','restore_comment') AND target IN (SELECT CAST(id AS TEXT) FROM comments WHERE author=?)) LIMIT 1''',(name,)*4).fetchone() or
        c.execute('SELECT 1 FROM post_control WHERE id IN (SELECT id FROM posts WHERE author=?)',(name,)).fetchone() or
        c.execute('SELECT 1 FROM comment_control WHERE id IN (SELECT id FROM comments WHERE author=?)',(name,)).fetchone())


def profile_visible(c,name):
    row=c.execute('SELECT profile_visible FROM privacy_settings WHERE name=?',(name,)).fetchone()
    return bool(row[0]) if row else True

def status(c,name,enabled):
    return {'profileVisible':profile_visible(c,name),'selfServiceDeletionAvailable':bool(enabled and mod.role(c,name)=='member' and not held(c,name)),
            'requests':rows(c,'SELECT id,kind,created FROM privacy_requests WHERE name=?',(name,)),
            'retention':{'sessionDays':7,'verificationMinutes':30,'resetMinutes':15,'mfaSetupMinutes':10,'sentimentDays':30,'rollingBackupCopies':7}}


def export(c,name):
    account=c.execute('SELECT name,prefs FROM users WHERE name=?',(name,)).fetchone()
    email=c.execute('SELECT email FROM account_emails WHERE name=?',(name,)).fetchone()
    return {'format':'macroscope-account-export-v1','generatedAt':datetime.now(timezone.utc).isoformat(),
        'account':{'username':account['name'],'preferences':json.loads(account['prefs']),'role':mod.role(c,name),'verifiedEmail':email[0] if email else None,
        'profileVisible':profile_visible(c,name),'mfaEnabled':recovery.enabled(c,name),'activeSessions':c.execute('SELECT COUNT(*) FROM sessions WHERE name=? AND expires>?',(name,time.time())).fetchone()[0]},
        'posts':rows(c,'SELECT id,title,body,topic,region,created,chart FROM posts WHERE author=?',(name,)),
        'comments':rows(c,'SELECT id,post,body,created FROM comments WHERE author=?',(name,)),
        'votes':rows(c,'SELECT post FROM votes WHERE author=?',(name,)),
        'forecasts':rows(c,'SELECT question,probability,reasoning,updated FROM forecasts WHERE author=?',(name,)),
        'sentiment':rows(c,'SELECT region,period,value,updated FROM sentiment WHERE author=?',(name,)),
        'profile':rows(c,'SELECT bio,interests FROM analyst_profiles WHERE author=?',(name,)),
        'privacyRequests':rows(c,'SELECT id,kind,created FROM privacy_requests WHERE name=?',(name,)),
        'scopeNote':'Self-service copy of structured account data and your contributions. Credentials, secrets, third-party moderation material, logs, backups and processor-held data are not included. Contact the operator for a complete access request and any necessary redaction review.'}


def request(c,name,kind):
    c.execute('INSERT OR IGNORE INTO privacy_requests VALUES(?,?,?,?)',(secrets.token_hex(16),name,kind,time.time()))
    return c.execute('SELECT id FROM privacy_requests WHERE name=? AND kind=?',(name,kind)).fetchone()[0]


def delete(c,name):
    if mod.role(c,name)!='member' or held(c,name):raise PermissionError('Manual review is required.')
    receipt=secrets.token_hex(16)
    # Remove the author's content and attribution; retain only thread structure for others' replies.
    c.execute("UPDATE posts SET author='[deleted]',title='Deleted discussion',body='This contribution was removed.',chart=NULL,created='' WHERE author=?",(name,))
    c.execute("UPDATE comments SET author='[deleted]',body='This contribution was removed.',created='' WHERE author=?",(name,))
    for table in ('votes','forecasts','sentiment','analyst_profiles'):
        c.execute(f'DELETE FROM {table} WHERE author=?',(name,))
    for table in ('sessions','account_emails','account_challenges','account_mfa','account_mfa_pending','account_recovery_codes','privacy_requests','privacy_settings','member_control'):
        c.execute(f'DELETE FROM {table} WHERE name=?',(name,))
    c.execute('INSERT INTO privacy_erasures VALUES(?,?,?)',(name,receipt,time.time()))
    c.execute('DELETE FROM users WHERE name=?',(name,))
    return receipt


def handle(c,name,d,box,enabled):
    if not name:raise PermissionError('Sign in first.')
    action=d.get('action')
    if action not in ('export','request_access','request_erasure','delete','profile_visibility'):raise ValueError('Unknown privacy action.')
    recovery.require_current(c,name,d,box)
    if action=='profile_visibility':
        visible=d.get('visible')
        if type(visible) is not bool:raise ValueError('Choose a valid visibility setting.')
        c.execute('INSERT INTO privacy_settings VALUES(?,?) ON CONFLICT(name) DO UPDATE SET profile_visible=excluded.profile_visible',(name,int(visible)))
        return {'profileVisible':visible,'message':'Analyst profile visibility updated.'},False
    if action=='export':return export(c,name),False
    if action=='request_access':return {'receipt':request(c,name,'access'),'message':'Access request recorded for operator review.'},False
    if action=='request_erasure':return {'receipt':request(c,name,'erasure'),'message':'Erasure request recorded for operator review.'},False
    if d.get('confirm')!='DELETE':raise ValueError('Type DELETE to confirm.')
    if not enabled or mod.role(c,name)!='member' or held(c,name):
        return {'receipt':request(c,name,'erasure'),'message':'Erasure request recorded; manual review is required.'},False
    return {'receipt':delete(c,name),'message':'Account removed from active records. Restricted restoration ledger and older backups remain subject to retention and erasure review.'},True


def cleanup(c,now=None):
    now=time.time() if now is None else now
    # Only time-limited operational records. No moderation evidence, active users or backups purged here.
    result={}
    for table in ('sessions','account_challenges','account_mfa_pending'):
        result[table]=c.execute(f'DELETE FROM {table} WHERE expires<=?',(now,)).rowcount
    result['account_mail_budget']=c.execute('DELETE FROM account_mail_budget WHERE started<=?',(now-recovery.MAIL_WINDOW,)).rowcount
    cutoff=datetime.fromtimestamp(now-30*86400,timezone.utc).isoformat()
    result['sentiment']=c.execute('DELETE FROM sentiment WHERE updated<?',(cutoff,)).rowcount
    return result
