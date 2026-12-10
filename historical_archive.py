"""Opt-in official historical metadata collection. Never called by the web server.

The pilot has a separate SQLite file, bounded to 64 MiB / 10,000 rows.
All network destinations are fixed official HTTPS endpoints. No article bodies.
"""
import argparse
import contextlib
import datetime as dt
import email.utils
import hashlib
import html
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import ssl
import stat
import time
import urllib.error
import urllib.parse
import urllib.request

import archive_index

NAME='historical_archive.db'
CAP=64*1024*1024
RESERVE=200*1024*1024
ROW_CAP=10000
MAX_RESPONSE=8*1024*1024
PAGE_SIZE=100
FED_ROOT='https://www.federalreserve.gov/newsevents/pressreleases/'
FED_INDEX='https://www.federalreserve.gov/newsevents/pressreleases.htm'
ONS_API='https://api.beta.ons.gov.uk/v1/search/releases'
ONS_ROOT='https://www.ons.gov.uk'
SOURCES=('fed','ons')
FED_RELEASE=re.compile(r'/newsevents/pressreleases/[a-z]+(\d{8})[a-z0-9]*\.htm')
ONS_RELEASE=re.compile(r'/releases/[a-zA-Z0-9_/-]+')
FINAL_YEAR=lambda:dt.date.today().year-1

def canonical_url(value):
    if not isinstance(value,str) or len(value)>1000 or any(ord(ch)<33 for ch in value):return None
    try:
        u=urllib.parse.urlsplit(value)
        if u.scheme not in ('http','https') or u.username or u.password or u.port is not None:return None
        host=u.hostname or ''
    except ValueError:return None
    path=u.path.rstrip('/')
    if host in ('federalreserve.gov','www.federalreserve.gov') and FED_RELEASE.fullmatch(path.lower()):
        return 'https://www.federalreserve.gov'+path.lower()
    if host in ('ons.gov.uk','www.ons.gov.uk') and ONS_RELEASE.fullmatch(path):
        return ONS_ROOT+path.lower()
    return None

def text_field(value,limit=500):
    if not isinstance(value,str):return ''
    return ' '.join(html.unescape(value).split())[:limit]

def tags(title):
    low=title.lower()
    mapping={'Growth':('gdp','growth','output','productivity','gross domestic'),
             'Inflation':('inflation','consumer price','producer price','cpi','rpi'),
             'Labour':('employment','labour','labor','earnings','wages','jobs'),
             'Interest rates':('interest rate','monetary policy','fomc','discount rate'),
             'Financial markets':('bank','financial','monetary','interest rate','fomc','credit','liquidity'),
             'Trade':('trade','exports','imports','tariff'),
             'Public debt':('debt','borrowing','public sector finance','fiscal'),
             'Real estate':('housing','house price','mortgage'),
             'Energy':('energy','oil','fuel'),
             'Technology & AI':('technology','artificial intelligence')}
    return [k for k,terms in mapping.items() if any(t in low for t in terms)]

def record(source,url,title,day,topics):
    key=canonical_url(url)
    title=text_field(title)
    if not key or not title or not topics:raise ValueError('Invalid publication metadata')
    if dt.date.fromisoformat(day).isoformat()!=day:raise ValueError('Invalid publication date')
    return dict(url=key,title=title,date=day,source='Federal Reserve' if source=='fed' else 'ONS',
                region='United States' if source=='fed' else 'United Kingdom',topics=topics,
                summary='',historical=True)

class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True);self.links=[];self.href=None;self.parts=[]
    def handle_starttag(self,tag,attrs):
        if tag=='a':
            self.href=dict(attrs).get('href');self.parts=[]
    def handle_data(self,data):
        if self.href is not None:self.parts.append(data)
    def handle_endtag(self,tag):
        if tag=='a' and self.href is not None:
            self.links.append((self.href,text_field(' '.join(self.parts))))
            self.href=None;self.parts=[]

def anchors(raw):
    p=Links();p.feed(raw.decode('utf-8','replace'));p.close();return p.links

def fed_year_url(raw,year):
    allowed={FED_ROOT+str(year)+'all.htm',FED_ROOT+str(year)+'-press.htm'}
    found={urllib.parse.urljoin(FED_INDEX,url) for url,title in anchors(raw) if title==str(year)}
    found=found & allowed
    if len(found)!=1:raise ValueError('Federal Reserve year index unavailable or ambiguous')
    return found.pop()

def parse_fed(raw,url,year):
    out={}
    for href,title in anchors(raw):
        key=canonical_url(urllib.parse.urljoin(url,href))
        if not key or not key.startswith(FED_ROOT):continue
        m=FED_RELEASE.fullmatch(urllib.parse.urlsplit(key).path)
        stamp=m.group(1)
        if stamp[:4]!=str(year):continue
        try: day=dt.date(int(stamp[:4]),int(stamp[4:6]),int(stamp[6:8])).isoformat()
        except ValueError:continue
        if not title:continue
        topic=tags(title)
        if '/monetary' in key:
            for t in ('Interest rates','Financial markets'):
                if t not in topic:topic.append(t)
        if not topic:continue
        out[key]=record('fed',key,title,day,topic)
    if not out or len(out)>2000:raise ValueError('Unexpected Federal Reserve archive shape')
    return list(out.values())

def ons_response(raw):
    d=json.loads(raw)
    if not isinstance(d,dict) or 'releases' not in d or not isinstance(d.get('breakdown'),dict):
        raise ValueError('Unexpected ONS response')
    total=d['breakdown'].get('total')
    if type(total) is not int or not 0<=total<=100000:raise ValueError('Invalid ONS total')
    rows=d['releases']
    if rows is None and total==0:rows=[]
    if not isinstance(rows,list) or len(rows)>PAGE_SIZE or any(not isinstance(row,dict) for row in rows):
        raise ValueError('Unexpected ONS response')
    return rows,total

def parse_ons(raw,year,month,offset):
    rows,total=ons_response(raw)
    if type(total) is not int or not 0<=total<=100000 or offset+len(rows)>total or (offset<total and not rows):
        raise ValueError('Invalid ONS pagination')
    out=[]
    for row in rows:
        desc=row.get('description',{})
        if not isinstance(desc,dict):raise ValueError('Invalid ONS description')
        if desc.get('published') is not True or desc.get('cancelled') or desc.get('postponed'):continue
        stamp=desc.get('release_date')
        if not isinstance(stamp,str):raise ValueError('Invalid ONS date')
        day=stamp[:10];title=text_field(desc.get('title'))
        if not day.startswith(f'{year:04d}-{month:02d}-') or not title:raise ValueError('ONS release outside requested period')
        topic=tags(title)
        if not topic:continue
        uri=row.get('uri')
        if not isinstance(uri,str) or not ONS_RELEASE.fullmatch(uri):raise ValueError('Invalid ONS release path')
        out.append(record('ons',ONS_ROOT+uri,title,day,topic))
    return out,len(rows),total

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError('Publisher redirect refused')

class Paused(Exception):
    def __init__(self,seconds):self.seconds=seconds

def fetch(url):
    u=urllib.parse.urlsplit(url)
    allowed=(url==FED_INDEX or (u.scheme=='https' and u.netloc=='www.federalreserve.gov' and not u.query and re.fullmatch(r'/newsevents/pressreleases/\d{4}(?:all|-press)\.htm',u.path)) or (u.scheme=='https' and u.netloc=='api.beta.ons.gov.uk' and u.path=='/v1/search/releases'))
    if not allowed or u.fragment:raise ValueError('Unapproved source endpoint')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req=urllib.request.Request(url,headers={'User-Agent':'MacroScope/0.5 (+https://github.com/Maxwellian0/MacroScope)','Accept-Encoding':'identity'})
    try:
        with opener.open(req,timeout=20) as response:
            if response.headers.get('Content-Encoding','identity').lower()!='identity':raise ValueError('Unexpected source encoding')
            result=response.read(MAX_RESPONSE+1)
            if len(result)>MAX_RESPONSE:raise ValueError('Source response too large')
            return result
    except urllib.error.HTTPError as e:
        if e.code in (429,503):
            value=e.headers.get('Retry-After','')
            try: delay=int(value)
            except ValueError:
                try:delay=int(email.utils.parsedate_to_datetime(value).timestamp()-time.time())+1
                except (ValueError,TypeError,OverflowError):delay=300
            # Preserve long legitimate pauses, but reject unrepresentable values.
            if delay>10*365*86400:raise ValueError('Invalid publisher cooldown') from None
            raise Paused(max(60,delay)) from None
        raise ValueError('Publisher HTTP error '+str(e.code)) from None

def checked_path(path):
    if os.path.lexists(path):
        s=path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o600:
            raise ValueError('Unexpected historical archive file metadata')

def readable_path(root):
    p=Path(root)/NAME
    if not os.path.lexists(p):return None
    checked_path(p)
    for suffix in ('-journal','-wal','-shm'):
        checked_path(p.with_name(p.name+suffix))
    return p

def space(root):
    if shutil.disk_usage(root).free < RESERVE+2*CAP:
        raise ValueError('Historical collection paused: protected free-space reserve')

@contextlib.contextmanager
def store(root):
    import fcntl  # CLI writer is Linux-only; read-only search remains portable.
    root=Path(root)
    if root.is_symlink() or not root.is_dir():raise ValueError('Invalid archive directory')
    space(root)
    p=root/NAME
    checked_path(p)
    lock=root/(NAME+'.lock')
    checked_path(lock)
    fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if not p.exists():
            os.close(os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600))
        checked_path(p)
        for suffix in ('-journal','-wal','-shm'):checked_path(root/(NAME+suffix))
        if any(os.path.lexists(root/(NAME+s)) for s in ('-wal','-shm')):raise ValueError('Unexpected historical WAL; inspect before import')
        with contextlib.closing(sqlite3.connect(p,timeout=5)) as c:
            c.execute('PRAGMA journal_mode=DELETE')
            c.execute('PRAGMA synchronous=FULL')
            page_size=c.execute('PRAGMA page_size').fetchone()[0]
            if c.execute('PRAGMA page_count').fetchone()[0]*page_size>CAP:raise ValueError('Archive already exceeds cap')
            c.execute('PRAGMA max_page_count='+str(CAP//page_size))
            with c:
                c.execute('CREATE TABLE IF NOT EXISTS archive(url TEXT PRIMARY KEY,payload TEXT NOT NULL,published TEXT NOT NULL)')
                archive_index.init(c)
                c.execute('CREATE TABLE IF NOT EXISTS import_progress(source TEXT,year INTEGER,month INTEGER NOT NULL,offset INTEGER NOT NULL,expected_total INTEGER,complete INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(source,year))')
                c.execute('CREATE TABLE IF NOT EXISTS source_pause(source TEXT PRIMARY KEY,until REAL NOT NULL)')
                c.execute('CREATE TABLE IF NOT EXISTS import_pages(year INTEGER,month INTEGER,offset INTEGER,fingerprint TEXT NOT NULL,n INTEGER NOT NULL,PRIMARY KEY(year,month,offset))')
                c.execute('CREATE TABLE IF NOT EXISTS import_seen(year INTEGER,month INTEGER,key TEXT,PRIMARY KEY(year,month,key))')
                c.execute('CREATE TABLE IF NOT EXISTS import_status(source TEXT PRIMARY KEY,status TEXT NOT NULL,updated REAL NOT NULL)')
            yield c
    finally:os.close(fd)

def page_identity(raw):
    rows,_=ons_response(raw)
    keys=[]
    for row in rows:
        uri=row.get('uri')
        if not isinstance(uri,str) or not ONS_RELEASE.fullmatch(uri):raise ValueError('Invalid ONS page identity')
        key=canonical_url(ONS_ROOT+uri)
        if not key:raise ValueError('Invalid ONS page identity')
        keys.append(key)
    if len(keys)!=len(set(keys)):raise ValueError('Duplicate identities in ONS page')
    fingerprint=hashlib.sha256(json.dumps(rows,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
    return keys,fingerprint

def next_step(c,root,source,year,request=fetch,sleep=time.sleep,clock=time.time,approval=None):
    try:
        result=_next_step(c,root,source,year,request,sleep,clock,approval=approval)
    except Paused:
        with c:c.execute('INSERT INTO import_status VALUES(?,?,?) ON CONFLICT(source) DO UPDATE SET status=excluded.status,updated=excluded.updated',(source,'cooldown',clock()))
        raise
    except (ValueError,OSError,sqlite3.Error):
        try:
            space(root)
            with c:c.execute('INSERT INTO import_status VALUES(?,?,?) ON CONFLICT(source) DO UPDATE SET status=excluded.status,updated=excluded.updated',(source,'review required',clock()))
        except (ValueError,OSError,sqlite3.Error):pass
        raise
    return result

def _next_step(c,root,source,year,request=fetch,sleep=time.sleep,clock=time.time,preview=False,approval=None):
    if source not in SOURCES or not 2006<=year<=FINAL_YEAR():raise ValueError('Choose a completed year from 2006 onward')
    if not preview:space(root)
    paused=c.execute('SELECT until FROM source_pause WHERE source=?',(source,)).fetchone()
    if paused and paused[0]>clock():raise Paused(int(paused[0]-clock())+1)
    row=c.execute('SELECT month,offset,expected_total,complete FROM import_progress WHERE source=? AND year=?',(source,year)).fetchone() or (1,0,None,0)
    month,offset,expected,complete=row
    audit=None
    if complete:return {'complete':True,'inserted':0,'month':month,'offset':offset,'alreadyComplete':True}
    start=list(row)
    try:
        if source=='fed':
            url=fed_year_url(request(FED_INDEX),year);sleep(3)
            items=parse_fed(request(url),url,year);month,offset,expected,complete=12,0,None,1
        else:
            import calendar
            params={'release-type':'type-published','sort':'release_date_asc','limit':PAGE_SIZE,'offset':offset,'highlight':'false','fromDate':f'{year:04d}-{month:02d}-01','toDate':f'{year:04d}-{month:02d}-{calendar.monthrange(year,month)[1]:02d}'}
            # Revalidate earlier pages before advancing; bound work per month.
            if offset>=2000:raise ValueError('ONS month exceeds bounded review window')
            previous=c.execute('SELECT offset,fingerprint,n FROM import_pages WHERE year=? AND month=? ORDER BY offset',(year,month)).fetchall()
            if sum(p[2] for p in previous)!=offset:raise ValueError('Checkpoint missing page evidence')
            for prior,fingerprint,count in previous:
                params['offset']=prior
                raw=request(ONS_API+'?'+urllib.parse.urlencode(params));sleep(3)
                _,n,total=parse_ons(raw,year,month,prior)
                if n!=count or total!=expected or page_identity(raw)[1]!=fingerprint:raise ValueError('ONS prior page changed; review checkpoint')
            params['offset']=offset
            raw=request(ONS_API+'?'+urllib.parse.urlencode(params))
            items,n,total=parse_ons(raw,year,month,offset)
            keys,fingerprint=page_identity(raw)
            if expected is not None and total!=expected:raise ValueError('ONS result count changed; review checkpoint before resuming')
            if total>2000:raise ValueError('ONS month exceeds bounded review window')
            if any(c.execute('SELECT 1 FROM import_seen WHERE year=? AND month=? AND key=?',(year,month,key)).fetchone() for key in keys):raise ValueError('ONS page overlap; review checkpoint')
            audit=(year,month,offset,fingerprint,n,keys)
            offset+=n;expected=total
            if offset>=total:
                if month==12:complete=1
                else:month+=1;offset=0;expected=None
    except Paused as e:
        if not preview:
            with c:c.execute('INSERT INTO source_pause VALUES(?,?) ON CONFLICT(source) DO UPDATE SET until=excluded.until',(source,clock()+e.seconds))
        raise
    before=c.execute('SELECT count(*) FROM archive').fetchone()[0]
    new=sum(c.execute('SELECT 1 FROM archive WHERE url=?',(item['url'],)).fetchone() is None for item in items)
    manifest={'source':source,'year':year,'start':start,'next':[month,offset,expected,complete],
              'records':sorted(items,key=lambda r:r['url']),'pageAudit':audit,'storedBefore':before,'new':new}
    digest=hashlib.sha256(json.dumps(manifest,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
    if preview:
        return {'source':source,'year':year,'startMonth':start[0],'startOffset':start[1],'candidates':len(items),
                'newRecords':new,'storedBefore':before,'storedAfter':before+new,'withinRowLimit':before+new<=ROW_CAP,
                'freeBytes':shutil.disk_usage(root).free,'minimumImportFreeBytes':RESERVE+2*CAP,
                'currentHistoricalBytes':(Path(root)/NAME).stat().st_size if (Path(root)/NAME).exists() else 0,
                'sourceRows':audit[4] if audit else len(items),'sourceTotal':total if audit else None,
                'emptyPublisherPage':bool(audit and total==0),'nextMonth':month,'nextOffset':offset,
                'completeAfterBatch':bool(complete),'manifestSHA256':digest,
                'earliest':min((r['date'] for r in items),default=None),'latest':max((r['date'] for r in items),default=None)}
    if approval is not None and approval!=(len(items),digest):raise ValueError('Approved candidate count or fingerprint changed')
    if before+new>ROW_CAP:raise ValueError('Historical record limit reached; checkpoint unchanged')
    space(root)
    with c:
        c.execute('BEGIN IMMEDIATE')
        before=c.execute('SELECT count(*) FROM archive').fetchone()[0]
        for item in items:
            c.execute('INSERT INTO archive VALUES(?,?,?) ON CONFLICT(url) DO NOTHING',(item['url'],json.dumps(item,ensure_ascii=False),item['date']))
        if audit:
            y,m,o,f,n,keys=audit
            c.execute('INSERT INTO import_pages VALUES(?,?,?,?,?)',(y,m,o,f,n))
            c.executemany('INSERT INTO import_seen VALUES(?,?,?)',((y,m,k) for k in keys))
        after=c.execute('SELECT count(*) FROM archive').fetchone()[0]
        if after>ROW_CAP:raise ValueError('Historical record limit reached; checkpoint unchanged')
        c.execute('INSERT INTO import_progress VALUES(?,?,?,?,?,?) ON CONFLICT(source,year) DO UPDATE SET month=excluded.month,offset=excluded.offset,expected_total=excluded.expected_total,complete=excluded.complete',(source,year,month,offset,expected,complete))
        c.execute('INSERT INTO import_status VALUES(?,?,?) ON CONFLICT(source) DO UPDATE SET status=excluded.status,updated=excluded.updated',(source,'period complete' if complete else 'checkpoint saved',clock()))
    return {'complete':bool(complete),'inserted':after-before,'month':month,'offset':offset,'totalStored':after}

def preview_collection(root,source,year,request=fetch,sleep=time.sleep,clock=time.time):
    # Never create a database, lock or checkpoint. Existing live DB is read-only.
    root=Path(root)
    if root.is_symlink() or not root.is_dir():raise ValueError('Invalid archive directory')
    path=readable_path(root)
    if path is None:
        # Minimal empty schema in RAM, no files created.
        with contextlib.closing(sqlite3.connect(':memory:')) as c:
            c.executescript('CREATE TABLE archive(url TEXT PRIMARY KEY);CREATE TABLE source_pause(source TEXT,until REAL);CREATE TABLE import_progress(source TEXT,year INTEGER,month INTEGER,offset INTEGER,expected_total INTEGER,complete INTEGER);CREATE TABLE import_pages(year INTEGER,month INTEGER,offset INTEGER,fingerprint TEXT,n INTEGER);CREATE TABLE import_seen(year INTEGER,month INTEGER,key TEXT);')
            c.execute('PRAGMA query_only=ON')
            return _next_step(c,root,source,year,request,sleep,clock,preview=True)
    if any(os.path.lexists(str(path)+s) for s in ('-journal','-wal','-shm')):raise ValueError('Historical sidecars require review')
    with contextlib.closing(sqlite3.connect(path.absolute().as_uri()+'?mode=ro',uri=True,timeout=5)) as c:
        c.execute('PRAGMA query_only=ON')
        c.execute('BEGIN')
        return _next_step(c,root,source,year,request,sleep,clock,preview=True)

def publisher_progress(c,schema='history'):
    if schema not in ('history','main'):raise ValueError('Invalid schema')
    out=[]
    tables={r[0] for r in c.execute("SELECT name FROM "+schema+".sqlite_master WHERE type='table'")}
    for key,label in (('fed','Federal Reserve'),('ons','ONS')):
        count=c.execute("SELECT count(*) FROM "+schema+".archive WHERE json_extract(payload,'$.source')=?",(label,)).fetchone()[0]
        periods=c.execute('SELECT year,month,offset,complete FROM '+schema+'.import_progress WHERE source=? ORDER BY year DESC LIMIT 30',(key,)).fetchall()
        pause=c.execute('SELECT until FROM '+schema+'.source_pause WHERE source=?',(key,)).fetchone()
        status=c.execute('SELECT status,updated FROM '+schema+'.import_status WHERE source=?',(key,)).fetchone() if 'import_status' in tables else None
        yearly=c.execute("SELECT substr(published,1,4),count(*),min(published),max(published) FROM "+schema+".archive WHERE json_extract(payload,'$.source')=? GROUP BY substr(published,1,4) ORDER BY 1 DESC LIMIT 100",(label,)).fetchall()
        empty=c.execute('SELECT year,month FROM '+schema+'.import_pages WHERE n=0 ORDER BY year,month LIMIT 1200').fetchall() if key=='ons' and 'import_pages' in tables else []
        target_start=2006 if key=='fed' else 2020
        target_end=FINAL_YEAR()
        processed={r[0] for r in c.execute('SELECT year FROM '+schema+'.import_progress WHERE source=? AND complete=1',(key,))}
        out.append({'publisher':label,'stored':count,'completedYears':len(processed),
                    'periods':[{'year':p[0],'month':p[1],'offset':p[2],'complete':bool(p[3])} for p in periods],
                    'yearCounts':[{'year':int(y),'stored':n,'earliest':a,'latest':b} for y,n,a,b in yearly],
                    'targetStart':target_start,'targetEnd':target_end,
                    'unprocessedTargetYears':[y for y in range(target_start,target_end+1) if y not in processed],
                    'emptySourceMonths':[{'year':y,'month':m} for y,m in empty],
                    'cooldownUntil':pause[0] if pause and pause[0]>time.time() else None,'status':status[0] if status else 'not started','updated':status[1] if status else None})
    return out

def verify_snapshot(path):
    path=Path(path).absolute()
    checked_path(path)
    if not path.is_file() or any(os.path.lexists(str(path)+suffix) for suffix in ('-journal','-wal','-shm')):
        raise ValueError('Snapshot must be standalone')
    with contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=ro&immutable=1',uri=True)) as c:
        if c.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]:raise ValueError('Snapshot integrity failure')
        required={'archive','archive_fts','import_progress','source_pause','import_pages','import_seen','import_status'}
        tables={r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required<=tables or 'users' in tables:raise ValueError('Unexpected historical snapshot schema')
        count=c.execute('SELECT count(*) FROM archive').fetchone()[0]
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb') as f:
        return {'records':count,'sha256':hashlib.file_digest(f,'sha256').hexdigest(),'bytes':path.stat().st_size}

BACKUP_NAME=re.compile(r'historical-\d{8}T\d{12}Z\.db')

def backup_entries(root):
    folder=Path(root)/'historical_backups'
    if not os.path.lexists(folder):return folder,[]
    st=folder.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:
        raise ValueError('Unexpected backup directory')
    entries=sorted(folder.iterdir(),key=lambda p:p.name)
    if len(entries)>2:raise ValueError('Unexpected snapshot count; inspect manually')
    for entry in entries:
        if not BACKUP_NAME.fullmatch(entry.name):raise ValueError('Unexpected backup entry; preserve and inspect manually')
        checked_path(entry)
    return folder,entries

def backup_inventory(root,retire=None,expected_hash=None):
    """List verified snapshots, or explicitly retire the oldest of two.
    Caller must independently verify encrypted external export and approve retirement.
    """
    import fcntl
    root=Path(root)
    if root.is_symlink() or not root.is_dir():raise ValueError('Invalid archive directory')
    lock=root/(NAME+'.lock')
    checked_path(lock)
    if not lock.is_file():
        folder,entries=backup_entries(root)
        if entries or retire:raise ValueError('Historical writer lock missing')
        return {'snapshots':[]}
    fd=os.open(lock,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,(fcntl.LOCK_EX if retire else fcntl.LOCK_SH)|fcntl.LOCK_NB)
        folder,entries=backup_entries(root)
        evidence=[{'filename':p.name,**verify_snapshot(p)} for p in entries]
        if retire is None:return {'snapshots':evidence}
        if not BACKUP_NAME.fullmatch(retire) or len(entries)!=2 or retire!=entries[0].name:
            raise ValueError('Only oldest of two verified snapshots may be retired')
        if evidence[0]['sha256']!=expected_hash:raise ValueError('Retirement hash mismatch')
        # Both snapshots verified above. Never touch account backups or live DB.
        entries[0].unlink()
        dirfd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(dirfd)
        finally:os.close(dirfd)
        return {'retired':retire,'snapshots':evidence[1:]}
    finally:os.close(fd)

def backup_history(root):
    import fcntl
    root=Path(root)
    if root.is_symlink() or not root.is_dir():raise ValueError('Invalid archive directory')
    path=readable_path(root)
    if path is None:raise ValueError('No historical database to back up')
    lock=root/(NAME+'.lock')
    checked_path(lock)
    fd=os.open(lock,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        # No active transaction or interrupted rollback may be ignored.
        if any(os.path.lexists(str(path)+s) for s in ('-journal','-wal','-shm')):raise ValueError('Historical sidecars require inspection')
        if path.stat().st_size>CAP:raise ValueError('Historical archive exceeds cap')
        if shutil.disk_usage(root).free<RESERVE+2*CAP+path.stat().st_size:raise ValueError('Insufficient protected backup space')
        folder=root/'historical_backups'
        if not os.path.lexists(folder):folder.mkdir(mode=0o700)
        st=folder.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:raise ValueError('Unexpected backup directory')
        _,entries=backup_entries(root)
        for entry in entries:verify_snapshot(entry)
        if len(entries)>=2:raise ValueError('Two historical snapshots retained; export and review before another')
        stamp=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
        final=folder/('historical-'+stamp+'.db')
        temp=folder/(final.name+'.partial')
        os.close(os.open(temp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600))
        try:
            with contextlib.closing(sqlite3.connect(path.absolute().as_uri()+'?mode=ro',uri=True)) as src,contextlib.closing(sqlite3.connect(temp)) as dst:
                src.backup(dst,pages=128,sleep=0.1)
            evidence=verify_snapshot(temp)
            with temp.open('rb') as handle:os.fsync(handle.fileno())
            os.link(temp,final)
        finally:
            temp.unlink()
            dirfd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(dirfd)
            finally:os.close(dirfd)
        if verify_snapshot(final)!=evidence:raise ValueError('Published snapshot verification mismatch')
        return {'filename':final.name,**evidence}
    finally:os.close(fd)

def main():
    p=argparse.ArgumentParser(description='Approved bounded historical import; never invoked at startup')
    p.add_argument('--source',choices=SOURCES);p.add_argument('--year',type=int)
    actions=p.add_mutually_exclusive_group()
    actions.add_argument('--backup',action='store_true',help='Create an independent verified historical snapshot, without network access')
    actions.add_argument('--preview',action='store_true',help='Preview one batch without writing any database')
    actions.add_argument('--list-backups',action='store_true',help='Verify and list historical snapshots')
    actions.add_argument('--retire-backup',metavar='FILENAME',help='Retire one older verified snapshot after external verification')
    p.add_argument('--backup-sha256')
    p.add_argument('--confirm-exported',action='store_true')
    p.add_argument('--expected-count',type=int)
    p.add_argument('--expected-manifest')
    p.add_argument('--steps',type=int,default=1,choices=range(1,11));p.add_argument('--confirm-import',action='store_true')
    args=p.parse_args()
    maintenance=args.backup or args.list_backups or args.retire_backup
    if not maintenance and not args.preview and (not args.confirm_import or os.getenv('MACROSCOPE_HISTORICAL_IMPORT')!='1'):
        p.error('Historical import disabled; explicit flag and environment opt-in required')
    if maintenance and (args.source or args.year or args.confirm_import or args.expected_count is not None or args.expected_manifest):p.error('Backup is separate from collection')
    if args.preview and (args.confirm_import or args.expected_count is not None or args.expected_manifest or os.getenv('MACROSCOPE_HISTORICAL_IMPORT')=='1'):p.error('Preview must run without import activation')
    if args.steps!=1:p.error('One batch per approval')
    if not maintenance and not args.preview and (args.expected_count is None or not 0<=args.expected_count<=2000 or not re.fullmatch(r'[a-f0-9]{64}',args.expected_manifest or '')):
        p.error('Exact reviewed candidate count and manifest SHA-256 required')
    if args.retire_backup and (not args.confirm_exported or not re.fullmatch(r'[a-f0-9]{64}',args.backup_sha256 or '')):p.error('Verified external export confirmation and SHA-256 required')
    if not args.retire_backup and (args.confirm_exported or args.backup_sha256):p.error('Backup retirement options require explicit retirement')
    if os.geteuid()!=10001 or os.getenv('MACROSCOPE_MODE')!='staging' or os.getenv('RAILWAY_VOLUME_MOUNT_PATH')!='/data' or not Path('/data').is_mount() or Path('/data').is_symlink():
        p.error('Run only as the application user on the authorised staging volume')
    if not maintenance and (args.source is None or args.year is None or not 2006<=args.year<=FINAL_YEAR()):p.error('Choose a source and completed year from 2006 onward')
    os.umask(0o077)
    try:
        if args.backup:
            print(json.dumps(backup_history('/data')),flush=True)
            return
        if args.list_backups or args.retire_backup:
            print(json.dumps(backup_inventory('/data',args.retire_backup,args.backup_sha256)),flush=True)
            return
        if args.preview:
            print(json.dumps(preview_collection('/data',args.source,args.year)),flush=True)
            return
        # Refuse any expansion without a verified existing historical snapshot.
        # The operator must still verify the latest encrypted external export.
        if readable_path('/data') is not None and not backup_inventory('/data')['snapshots']:
            raise ValueError('Create and verify historical backup before expanding')
        with store('/data') as c:
            result=next_step(c,'/data',args.source,args.year,approval=(args.expected_count,args.expected_manifest))
            print(json.dumps(result),flush=True)
    except Paused as e:p.exit(2,'Publisher cooldown; retry no earlier than '+str(e.seconds)+' seconds.\n')
    except (ValueError,OSError,sqlite3.Error):p.exit(2,'Historical import stopped safely; inspect storage, publisher response and checkpoint before retrying.\n')

if __name__=='__main__':main()
