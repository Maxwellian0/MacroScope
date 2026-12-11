"""Additive community moderation for MacroScope staging. Never deletes content."""
import hmac
import os
import sqlite3
from datetime import datetime, timezone

GUIDELINES = 'Discuss evidence in good faith; cite sources and distinguish forecasts from facts. No harassment, hate, threats, spam, impersonation, scams, doxxing or misleading promotion. Report concerns rather than retaliating. Moderators may hide content, lock discussions or suspend accounts.'


def init(c):
    c.executescript('''CREATE TABLE IF NOT EXISTS member_control(name TEXT PRIMARY KEY,role TEXT NOT NULL DEFAULT 'member',suspended INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS post_control(id INTEGER PRIMARY KEY,hidden INTEGER NOT NULL DEFAULT 0,pinned INTEGER NOT NULL DEFAULT 0,locked INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS comment_control(id INTEGER PRIMARY KEY,hidden INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY,reporter TEXT NOT NULL,kind TEXT NOT NULL,target TEXT NOT NULL,reason TEXT NOT NULL,created TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'open',UNIQUE(reporter,kind,target));
    CREATE TABLE IF NOT EXISTS mod_audit(id INTEGER PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL,reason TEXT NOT NULL,created TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS announcement(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL,updated TEXT NOT NULL);''')


def now():
    return datetime.now(timezone.utc).isoformat()


def role(c,user):
    if not user:return 'guest'
    r=c.execute('SELECT role,suspended FROM member_control WHERE name=?',(user,)).fetchone()
    return ('suspended' if r[1] else r[0]) if r else 'member'


def claim_available(c):
    return len(os.getenv('MACROSCOPE_ADMIN_SETUP_KEY',''))>=32 and not c.execute("SELECT 1 FROM member_control WHERE role='admin'").fetchone()


def text(d,k,n):
    v=d.get(k)
    if not isinstance(v,str) or not 1<=len(v.strip())<=n:raise ValueError('Invalid '+k)
    return v.strip()


def target(c,kind,value):
    if kind=='user':
        if not isinstance(value,str) or not c.execute('SELECT 1 FROM users WHERE name=?',(value,)).fetchone():raise ValueError('Account not found')
        return value
    if kind not in ('post','comment'):raise ValueError('Invalid report type')
    if type(value) is not int or not 0<value<2**63:raise ValueError('Invalid content ID')
    table='posts' if kind=='post' else 'comments'
    if not c.execute('SELECT 1 FROM '+table+' WHERE id=?',(value,)).fetchone():raise ValueError('Content not found')
    return str(value)


def audit(c,user,action,value,reason):
    c.execute('INSERT INTO mod_audit(actor,action,target,reason,created) VALUES(?,?,?,?,?)',(user,action,value,reason,now()))


def invalidate_authority(c,name):
    # Never let a previously issued session or recovery challenge inherit a new role.
    for table in ('sessions','account_challenges','account_mfa_pending'):
        c.execute(f'DELETE FROM {table} WHERE name=?',(name,))

def action(c,user,d):
    # Caller holds a write transaction. Authorization is checked for every action.
    r=role(c,user);a=d.get('action')
    if r in ('guest','suspended'):raise PermissionError('Sign in to participate')
    if a=='claim':
        key=d.get('key');expected=os.getenv('MACROSCOPE_ADMIN_SETUP_KEY','')
        if not claim_available(c) or not isinstance(key,str) or len(key)>256 or not hmac.compare_digest(key.encode(),expected.encode()):raise PermissionError('Administrator setup is unavailable or the key is incorrect')
        c.execute("INSERT INTO member_control(name,role) VALUES(?,'admin') ON CONFLICT(name) DO UPDATE SET role='admin'",(user,))
        invalidate_authority(c,user)
        audit(c,user,a,user,'Initial owner setup');return
    if a=='report':
        kind=d.get('kind');value=target(c,kind,d.get('target'));reason=text(d,'reason',1000)
        if c.execute("SELECT COUNT(*) FROM reports WHERE reporter=? AND julianday(created)>=julianday('now','-1 day')",(user,)).fetchone()[0]>=20:raise ValueError('Daily report limit reached')
        try:c.execute('INSERT INTO reports(reporter,kind,target,reason,created) VALUES(?,?,?,?,?)',(user,kind,value,reason,now()))
        except sqlite3.IntegrityError as e:
            if 'UNIQUE constraint failed' in str(e):raise ValueError('You have already reported this item') from None
            raise
        return
    if r not in ('admin','moderator'):raise PermissionError('Moderator access required')
    reason=text(d,'reason',1000)
    if a in ('hide_post','restore_post','pin','unpin','lock','unlock','hide_comment','restore_comment'):
        kind='comment' if a.endswith('_comment') else 'post';value=target(c,kind,d.get('target'));i=int(value)
        table=kind+'_control';column='pinned' if a in ('pin','unpin') else 'locked' if a in ('lock','unlock') else 'hidden';flag=int(a in ('hide_post','hide_comment','pin','lock'))
        c.execute(f'INSERT INTO {table}(id,{column}) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET {column}=excluded.{column}',(i,flag))
    elif a in ('resolve_report','reopen_report'):
        i=d.get('target')
        if type(i) is not int or not 0<i<2**63:raise ValueError('Invalid report ID')
        if not c.execute('UPDATE reports SET status=? WHERE id=?',('resolved' if a=='resolve_report' else 'open',i)).rowcount:raise ValueError('Report not found')
        value=str(i)
    elif a in ('suspend','reinstate','promote','demote'):
        if r!='admin':raise PermissionError('Administrator access required')
        value=target(c,'user',d.get('target'))
        # Protect all administrator records, including suspended ones. No HTTP role removal.
        if value==user or c.execute("SELECT 1 FROM member_control WHERE name=? AND role='admin'",(value,)).fetchone():raise PermissionError('Cannot modify the owner account')
        if a in ('suspend','reinstate'):
            c.execute('INSERT INTO member_control(name,suspended) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET suspended=excluded.suspended',(value,int(a=='suspend')))
            if a=='suspend':invalidate_authority(c,value)
        else:
            c.execute('INSERT INTO member_control(name,role) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET role=excluded.role',(value,'moderator' if a=='promote' else 'member'))
            invalidate_authority(c,value)
    elif a in ('announce','clear_announcement'):
        if r!='admin':raise PermissionError('Administrator access required')
        value='platform';body=text(d,'body',2000) if a=='announce' else ''
        c.execute('INSERT INTO announcement VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body,updated=excluded.updated',(body,now()))
    else:raise ValueError('Unknown moderation action')
    audit(c,user,a,value,reason)


def announcement(c):
    row=c.execute('SELECT body FROM announcement WHERE id=1').fetchone()
    return row[0] if row else ''


def visible_posts(c):
    return c.execute('SELECT p.*,COALESCE(m.pinned,0) pinned,COALESCE(m.locked,0) locked FROM posts p LEFT JOIN post_control m ON p.id=m.id WHERE COALESCE(m.hidden,0)=0 ORDER BY pinned DESC,p.id DESC')


def visible_comments(c,pid):
    return c.execute('SELECT c.id,c.author,c.body,c.created FROM comments c LEFT JOIN comment_control m ON c.id=m.id WHERE c.post=? AND COALESCE(m.hidden,0)=0 ORDER BY c.id',(pid,))


def dashboard(c,user,q=''):
    r=role(c,user);out={'role':r,'canClaim':r=='member' and claim_available(c),'guidelines':GUIDELINES}
    if r not in ('admin','moderator'):return out
    def rows(sql,args=()):return [dict(x) for x in c.execute(sql,args)]
    out['counts']={k:c.execute(sql).fetchone()[0] for k,sql in {
        'Accounts':'SELECT COUNT(*) FROM users','Discussions':'SELECT COUNT(*) FROM posts','Replies':'SELECT COUNT(*) FROM comments','Forecasts':'SELECT COUNT(*) FROM forecasts','Votes':'SELECT COUNT(*) FROM votes','Open reports':"SELECT COUNT(*) FROM reports WHERE status='open'",'Suspended accounts':'SELECT COUNT(*) FROM member_control WHERE suspended=1'}.items()}
    out['activity']=rows("SELECT substr(created,1,10) day,COUNT(*) count FROM posts WHERE created>=date('now','-29 days') GROUP BY day ORDER BY day")
    out['users']=rows("SELECT u.name,COALESCE(m.role,'member') role,COALESCE(m.suspended,0) suspended FROM users u LEFT JOIN member_control m ON u.name=m.name WHERE instr(lower(u.name),lower(?))>0 ORDER BY u.name LIMIT 100",(q[:100],))
    out['posts']=rows('SELECT p.id,p.author,p.title,p.body,COALESCE(m.hidden,0) hidden,COALESCE(m.locked,0) locked,COALESCE(m.pinned,0) pinned FROM posts p LEFT JOIN post_control m ON p.id=m.id WHERE instr(lower(p.title),lower(?))>0 OR instr(lower(p.author),lower(?))>0 ORDER BY p.id DESC LIMIT 100',(q[:100],q[:100]))
    out['comments']=rows('SELECT c.id,c.post,c.author,c.body,COALESCE(m.hidden,0) hidden FROM comments c LEFT JOIN comment_control m ON c.id=m.id WHERE instr(lower(c.body),lower(?))>0 OR instr(lower(c.author),lower(?))>0 ORDER BY c.id DESC LIMIT 100',(q[:100],q[:100]))
    out['reports']=rows("SELECT r.*,CASE r.kind WHEN 'post' THEN (SELECT title||': '||body FROM posts WHERE id=CAST(r.target AS INTEGER)) WHEN 'comment' THEN (SELECT body FROM comments WHERE id=CAST(r.target AS INTEGER)) ELSE r.target END evidence FROM reports r ORDER BY (status='open') DESC,id DESC LIMIT 100")
    out['audit']=rows('SELECT * FROM mod_audit ORDER BY id DESC LIMIT 100')
    out['announcement']=announcement(c)
    return out
