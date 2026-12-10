"""MacroScope v0.5 private staging server; not approved for public launch."""
import os, json, sqlite3, secrets, hashlib, hmac, time, urllib.request, urllib.parse, xml.etree.ElementTree as ET, re
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from contextlib import closing
from launch_config import settings, valid_gate, backup_database
from backup_lifecycle import retention
import threading, logging
import moderation as mod
import intelligence as econ
import site_pages as site
import account_security as sec
import account_recovery as recovery
import privacy
import archive_index
import historical_archive
import infrastructure as infra
import security_review as hardening
from contextlib import contextmanager
ROOT=Path(__file__).resolve().parent
DB=ROOT/'macroscope.db'
MODE='local'
STAGING_PASSWORD=''
ORIGIN=''
CREDENTIAL_UPGRADE=False
MAIL=None
MFA_BOX=None
SELF_SERVICE_ERASURE=False
LIMITS=sec.Limits()
CACHE={}
CACHE_GUARD=threading.Lock()
CACHE_MAX_ENTRIES=64
CACHE_MAX_ITEM_BYTES=512*1024
UPSTREAM_SLOTS=threading.BoundedSemaphore(8)
CACHE_LOCKS=tuple(threading.RLock() for _ in range(64))
TOPICS=['Growth','Inflation','Interest rates','Labour','Technology & AI','Real estate','Trade','Public debt','Energy','Financial markets']
REGIONS=['Global','United Kingdom','United States','Euro area','China','India','Japan','Canada','Brazil','Australia','South Africa','Germany','France','Mexico','Indonesia','Nigeria','Saudi Arabia','South Korea','Italy','Spain']
CODES=dict(zip(REGIONS,['WEO','GBR','USA','EURO','CHN','IND','JPN','CAN','BRA','AUS','ZAF','DEU','FRA','MEX','IDN','NGA','SAU','KOR','ITA','ESP']))
IND={'Growth':'NGDP_RPCH','Inflation':'PCPIPCH','Labour':'LUR','Public debt':'GGXWDG_NGDP'}
FEEDS=[('Federal Reserve','United States','Interest rates','https://www.federalreserve.gov/feeds/press_monetary.xml'),('Bank of England','United Kingdom','Interest rates','https://www.bankofengland.co.uk/rss/news'),('ECB','Euro area','Interest rates','https://www.ecb.europa.eu/rss/press.html'),('Reserve Bank of Australia','Australia','Interest rates','https://www.rba.gov.au/rss/rss-cb-media-releases.xml')]

FEEDS += [('US Bureau of Labor Statistics','United States','Inflation','https://www.bls.gov/feed/cpi.rss'),('US Bureau of Labor Statistics','United States','Labour','https://www.bls.gov/feed/empsit.rss'),('Statistics Canada','Canada','Growth','https://www150.statcan.gc.ca/n1/rss/dai-quo/36-eng.atom')]

# Independent official US economic releases; these do not replace BLS CPI/payroll releases.
FEEDS += [('US Bureau of Economic Analysis','United States','Growth','https://apps.bea.gov/rss/rss.xml')]

def now(): return datetime.now(timezone.utc).isoformat()
def conn():
    c=sqlite3.connect(DB,timeout=10);c.row_factory=sqlite3.Row;return c

@contextmanager
def transaction():
    with closing(conn()) as c, c:
        yield c

def init():
    with closing(conn()) as c:
        c.execute('PRAGMA journal_mode=WAL')
    with transaction() as c:
        c.executescript('''CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt TEXT NOT NULL, hash TEXT NOT NULL, prefs TEXT NOT NULL DEFAULT '{}');
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, name TEXT, expires REAL);
        CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY, author TEXT, title TEXT, body TEXT, topic TEXT, region TEXT, created TEXT);
        CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY, post INTEGER, author TEXT, body TEXT, created TEXT);
        CREATE TABLE IF NOT EXISTS votes(post INTEGER, author TEXT, PRIMARY KEY(post,author));
        CREATE TABLE IF NOT EXISTS forecasts(question TEXT, author TEXT, probability INTEGER, reasoning TEXT, updated TEXT, PRIMARY KEY(question,author));
        CREATE TABLE IF NOT EXISTS archive(url TEXT PRIMARY KEY, payload TEXT NOT NULL, published TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS resolutions(question TEXT PRIMARY KEY, outcome INTEGER, evidence TEXT);
        CREATE TABLE IF NOT EXISTS sentiment(author TEXT,region TEXT,period TEXT,value INTEGER,updated TEXT,PRIMARY KEY(author,region,period));
        CREATE TABLE IF NOT EXISTS analyst_profiles(author TEXT PRIMARY KEY,bio TEXT,interests TEXT);''')

        if 'chart' not in [r[1] for r in c.execute('PRAGMA table_info(posts)')]:c.execute('ALTER TABLE posts ADD COLUMN chart TEXT')

    with transaction() as c:
        mod.init(c);econ.init(c);recovery.init(c);privacy.init(c);archive_index.init(c)
    seed=ROOT/'archive_seed.json'
    if seed.exists():archive_store(json.loads(seed.read_text(encoding='utf-8')))

def request(url, timeout=8):
    req=urllib.request.Request(url,headers={'User-Agent':'MacroScopePrototype/1.0 (economic research dashboard)'})
    if not UPSTREAM_SLOTS.acquire(timeout=2):raise TimeoutError('Upstream concurrency budget exhausted')
    try:
        with urllib.request.urlopen(req,timeout=timeout) as r:
            raw=r.read(5_000_001)
            if len(raw)>5_000_000:raise ValueError('Upstream response exceeds size limit')
            return raw
    finally:UPSTREAM_SLOTS.release()

def cached(key,fn,ttl=1800):
    # Coalesce refreshes and bound retained entries; never truncate a response.
    with CACHE_LOCKS[hash(key)%len(CACHE_LOCKS)]:
        with CACHE_GUARD:
            old=CACHE.get(key)
            if old:
                CACHE.pop(key);CACHE[key]=old
        if old and time.time()-old[0]<ttl: return old[1]
        try:
            data=fn()
            size=len(json.dumps(data,ensure_ascii=False).encode())
            if size<=CACHE_MAX_ITEM_BYTES:
                with CACHE_GUARD:
                    CACHE.pop(key,None);CACHE[key]=(time.time(),data)
                    while len(CACHE)>CACHE_MAX_ENTRIES:del CACHE[next(iter(CACHE))]
            return data
        except Exception:
            if old: return {**old[1],'stale':True}
            raise


def indicators(region,topic):
    code=CODES[region];ind=IND[topic];year=datetime.now().year
    def fetch():
        # World aggregate is identified as WEOWORLD by IMF; resolve known alternate IDs if necessary.
        ids=['WEOWORLD','WEO','WORLD'] if region=='Global' else [code]
        for cid in ids:
            url=f'https://www.imf.org/external/datamapper/api/v1/{ind}/{cid}?periods='+','.join(map(str,range(year-5,year+3)))
            try:
                d=json.loads(request(url));series=d['values'][ind].get(cid,{})
                if series: return {'series':series,'source':'IMF World Economic Outlook / DataMapper','url':'https://www.imf.org/external/datamapper/datasets/WEO','fetched':now(),'stale':False}
            except Exception: continue
        raise ValueError('No series returned by IMF')
    return cached('ind:'+region+topic,fetch,3600)

def news():
    def feed(spec):
        source,region,topic,url=spec
        try:
            root=ET.fromstring(request(url));out=[]
            if root.tag.rsplit('}',1)[-1].lower() not in ('rss','feed','rdf'):raise ValueError('Not an RSS or Atom feed')
            entries=root.findall('.//item') or root.findall('.//{http://www.w3.org/2005/Atom}entry')
            for i in entries[:12]:
                ns='{http://www.w3.org/2005/Atom}';title=i.findtext('title') or i.findtext(ns+'title','');link=i.findtext('link','');date=i.findtext('pubDate') or i.findtext(ns+'published') or i.findtext(ns+'updated','')
                if not link:
                    link=next((l.get('href','') for l in i.findall(ns+'link') if l.get('rel','alternate')=='alternate'),'')
                link=urllib.parse.urljoin(url,link.strip()) if link else ''
                if not title or not link.startswith('https://'):continue
                try: date=parsedate_to_datetime(date).isoformat()
                except Exception: pass
                # Classification is deliberately conservative: source topic plus keyword matches.
                text=title.lower(); tags=[topic]
                for t,words in {'Growth':['gdp','growth'],'Inflation':['inflation','prices'],'Labour':['employment','labour','labor','jobs'],'Financial markets':['bank','financial','market'],'Energy':['energy','oil'],'Trade':['trade','tariff'],'Public debt':['debt','fiscal'],'Technology & AI':['technology','artificial intelligence'],'Real estate':['housing','mortgage']}.items():
                    if any(w in text for w in words) and t not in tags: tags.append(t)
                out.append(dict(title=title,url=link,date=date,source=source,region=region,topics=tags))
            if entries and not out:raise ValueError('No usable feed items')
            return out,True,''
        except Exception as exc:
            detail=source+' / '+topic+': '+econ.error_kind(exc)
            logging.warning('News source failed: %s',detail)
            return [],False,detail
    def fetch():
        with ThreadPoolExecutor(max_workers=4) as ex: results=list(ex.map(feed,FEEDS))
        items=[x for arr,ok,err in results for x in arr]
        if not any(ok for arr,ok,err in results):raise ValueError('No feeds reachable')
        return {'items':sorted(items,key=lambda x:x['date'],reverse=True),'fetched':now(),'stale':False,'sourcesOnline':sum(ok for arr,ok,err in results),'sourcesTotal':len(FEEDS),'sourceErrors':[err for arr,ok,err in results if not ok]}
    data=cached('news',fetch,900);archive_store(data['items']);return data

# World Development Indicators: real output levels in constant 2015 USD, and separate market indicators.
WB_CODES={**CODES,'Global':'WLD','Euro area':'EMU'}
WB_SERIES={'Agriculture & fishing':'NV.AGR.TOTL.KD','Industry (including construction)':'NV.IND.TOTL.KD','Manufacturing (subset)':'NV.IND.MANF.KD','Services':'NV.SRV.TOTL.KD','Total GDP':'NY.GDP.MKTP.KD'}
WB_MARKETS={'High-tech exports (% of manufactured exports)':'TX.VAL.TECH.MF.ZS','ICT service exports (% of service exports)':'BX.GSR.CCIS.ZS','Renewable energy (% of final energy use)':'EG.FEC.RNEW.ZS','Internet use (% of population)':'IT.NET.USER.ZS','Exports of goods & services (% of GDP)':'NE.EXP.GNFS.ZS'}
def production(region):
    def fetch():
        def get(pair):
            name,code=pair
            try:
                d=json.loads(request(f'https://api.worldbank.org/v2/country/{WB_CODES[region]}/indicator/{code}?format=json&date=1999:{datetime.now().year}&per_page=100'))
                if not isinstance(d,list) or len(d)<2 or not d[1]:return name,{}
                return name,{str(r['date']):r['value']/(1e9 if name in WB_SERIES else 1) for r in d[1] if isinstance(r.get('value'),(int,float))}
            except Exception:return name,{}
        with ThreadPoolExecutor(max_workers=10) as pool:
            allseries=dict(pool.map(get,list(WB_SERIES.items())+list(WB_MARKETS.items())))
        series={k:allseries[k] for k in WB_SERIES if allseries[k]}
        markets={k:allseries[k] for k in WB_MARKETS if allseries[k]}
        if not series:raise ValueError('No World Bank output data')
        return {'series':series,'markets':markets,'source':'World Bank · World Development Indicators','url':'https://wdi.worldbank.org/table/4.2','unit':'USD billions, constant 2015 prices','kind':'World Bank historical series','fetched':now(),'total':'Total GDP','subset':['Manufacturing (subset)'],'note':'GDP includes taxes less subsidies on products; value added sectors do not necessarily sum to GDP. Manufacturing is a subset of industry. Historical values may be revised. Market indicators use percentages.','marketCodes':WB_MARKETS,'indicatorCodes':WB_SERIES}
    return cached('production:'+region,fetch,21600)
MAP_IND={'growth':'NY.GDP.MKTP.KD.ZG','inflation':'FP.CPI.TOTL.ZG','jobs':'SL.UEM.TOTL.ZS','manufacturing':'NV.IND.MANF.ZS','trade':'NE.EXP.GNFS.ZS'}
def heatmap(ind,year):
    code=MAP_IND[ind]
    def fetch():
        d=json.loads(request(f'https://api.worldbank.org/v2/country/all/indicator/{code}?format=json&date={year}&per_page=400'))
        if not isinstance(d,list) or len(d)<2 or not d[1]:raise ValueError('No observations')
        vals={r['countryiso3code']:r['value'] for r in d[1] if r.get('countryiso3code') and str(r.get('date'))==str(year) and isinstance(r.get('value'),(int,float))}
        if not vals:raise ValueError('No observations')
        return {'values':vals,'source':'World Bank · World Development Indicators','url':'https://data.worldbank.org/indicator/'+code,'fetched':now()}
    return cached(f'heatmap:{ind}:{year}',fetch,21600)
def watch(region,ind):
    code=MAP_IND[ind]
    def fetch():
        d=json.loads(request(f'https://api.worldbank.org/v2/country/{WB_CODES[region]}/indicator/{code}?format=json&date=1999:{datetime.now().year}&per_page=100'))
        if not isinstance(d,list) or len(d)<2 or not d[1]:raise ValueError('No observations')
        series={r['date']:r['value'] for r in d[1] if isinstance(r.get('value'),(int,float))}
        if not series:raise ValueError('No observations')
        return {'series':series,'url':'https://data.worldbank.org/indicator/'+code,'fetched':now()}
    return cached(f'watch:{region}:{ind}',fetch,900)
def validate_chart(s):
    if not isinstance(s,dict):raise ValueError('Invalid chart')
    ds=s.get('dataset');ind=s.get('indicator');mode=s.get('mode');start=s.get('start');end=s.get('end');countries=s.get('countries')
    un=json.loads((ROOT/'production_snapshot.json').read_text(encoding='utf-8'))
    allowed={'un':(set(un),set(un['United Kingdom']['series']),{'index','growth'}),'wb':(set(REGIONS),set(WB_SERIES),{'level','index','growth'}),'markets':(set(REGIONS),set(WB_MARKETS),{'raw'}),'imf':(set(REGIONS),set(IND),{'raw'}),'oecd':({'Global','United States','Euro area','China'},{'Growth'},{'raw'})}
    if ds not in allowed:raise ValueError('Invalid dataset')
    cs,inds,modes=allowed[ds]
    if ind not in inds or mode not in modes or not isinstance(start,int) or not isinstance(end,int) or not 1999<=start<=end<=2028 or not isinstance(countries,list) or not 1<=len(countries)<=6 or not all(isinstance(c,str) and c in cs for c in countries) or len(set(countries))!=len(countries):raise ValueError('Invalid chart selection')
    return {'dataset':ds,'indicator':ind,'mode':mode,'start':start,'end':end,'countries':countries}

def archive_store(items):
    with transaction() as c:
        for n in items:
            if n.get('url','').startswith('https://'):
                c.execute('INSERT INTO archive VALUES(?,?,?) ON CONFLICT(url) DO UPDATE SET payload=excluded.payload,published=excluded.published',(n['url'],json.dumps(n,ensure_ascii=False),n.get('date','')))
def archive_items(params=None):
    # No historical DB is created at startup or by a request.
    def read(history=None):
        with closing(sqlite3.connect(Path(DB).resolve().as_uri()+'?mode=ro',uri=True,timeout=10)) as c:
            if history is not None:
                c.create_function('history_key',1,historical_archive.canonical_url,deterministic=True)
                c.execute('ATTACH DATABASE ? AS history',(history.absolute().as_uri()+'?mode=ro',))
            c.execute('PRAGMA query_only=ON')
            c.execute('BEGIN')
            result=archive_index.page(c,params,history=history is not None)
            result['coverage']['publishers']=historical_archive.publisher_progress(c) if history is not None else [
                {'publisher':name,'stored':0,'completedYears':0,'periods':[],'status':'not started','cooldownUntil':None}
                for name in ('Federal Reserve','ONS')]
            return result
    try:
        history=historical_archive.readable_path(Path(DB).parent)
    except (OSError,ValueError):
        history=None
        unavailable=True
    else:
        unavailable=False
    if history is not None:
        try:return read(history)
        except sqlite3.Error:
            unavailable=True
    result=read()
    if unavailable:
        result['coverage']['historicalUnavailable']=True
        result['coverage']['publishers']=[]
    return result

# v0.4 data services; external calls are cached and fail explicitly.
TRADE_CODES={'USA':842,'GBR':826,'CHN':156,'IND':699,'JPN':392,'CAN':124,'BRA':76,'AUS':36,'ZAF':710,'DEU':276,'FRA':251,'MEX':484,'IDN':360,'NGA':566,'SAU':682,'KOR':410,'ITA':381,'ESP':724,'NLD':528,'IRL':372,'VNM':704,'TWN':490}
PROFILE_IND={'Population':'SP.POP.TOTL','GDP (current US$)':'NY.GDP.MKTP.CD','GDP per capita (current US$)':'NY.GDP.PCAP.CD','Real GDP growth':'NY.GDP.MKTP.KD.ZG','Consumer inflation':'FP.CPI.TOTL.ZG','Unemployment':'SL.UEM.TOTL.ZS','Manufacturing share':'NV.IND.MANF.ZS','Exports share':'NE.EXP.GNFS.ZS'}
def trade(region,year,flow):
    iso=WB_CODES[region]; reporter=TRADE_CODES[iso]
    def fetch():
        partners=[(k,v) for k,v in TRADE_CODES.items() if k!=iso];out=[]
        # Query explicit partner codes, no world total or regional aggregates.
        for i in range(0,len(partners),5):
            batch=partners[i:i+5];params={'reporterCode':reporter,'period':year,'partnerCode':','.join(str(v) for k,v in batch),'cmdCode':'TOTAL','flowCode':flow,'partner2Code':0,'customsCode':'C00','motCode':0,'maxRecords':500}
            response=json.loads(request('https://comtradeapi.un.org/public/v1/preview/C/A/HS?'+urllib.parse.urlencode(params)))
            if not isinstance(response.get('data'),list):raise ValueError('Invalid trade source response')
            for row in response['data']:
                val=row.get('primaryValue');pcode=str(row.get('partnerCode'));code=next((k for k,v in batch if str(v)==pcode),None)
                if code and isinstance(val,(int,float)) and val>=0 and str(row.get('period'))==str(year) and row.get('flowCode')==flow and str(row.get('cmdCode'))=='TOTAL':
                    out.append({'code':code,'name':str(row.get('partnerDesc') or code),'value':val/1e9})
        return {'rows':list({r['code']:r for r in out}.values()),'fetched':now(),'source':'UN Comtrade'}
    return cached(f'trade:{iso}:{year}:{flow}',fetch,86400)
def country_profile(region):
    def fetch():
        def one(pair):
            label,code=pair
            try:
                data=json.loads(request(f'https://api.worldbank.org/v2/country/{WB_CODES[region]}/indicator/{code}?format=json&date=2000:2025&per_page=100'))
                return label,{str(r['date']):r['value'] for r in data[1] or [] if isinstance(r.get('value'),(int,float))}
            except Exception:return label,{}
        with ThreadPoolExecutor(max_workers=4) as pool:series=dict(pool.map(one,PROFILE_IND.items()))
        if not any(series.values()):raise ValueError('No data returned')
        return {'series':series,'source':'World Bank WDI','fetched':now()}
    return cached('profile:'+region,fetch,86400)
def community(c):
    cutoff=datetime.fromtimestamp(time.time()-30*86400,timezone.utc).isoformat()
    # Only publish cohort-level counts; suppress small cohorts.
    sentiment=hardening.sentiment_counts(c,cutoff)
    profiles={r['author']:{'bio':r['bio'],'interests':r['interests']} for r in c.execute('SELECT p.* FROM analyst_profiles p LEFT JOIN privacy_settings v ON p.author=v.name WHERE COALESCE(v.profile_visible,1)=1')}
    return {'sentiment':sentiment,'profiles':profiles}
def community_action(c,user,d):
    if d.get('action')=='sentiment':
        region,period,value=d.get('region'),d.get('period'),d.get('value')
        if region not in REGIONS or period not in ('3 months','12 months') or type(value) is not int or value not in (-1,0,1):raise ValueError('Invalid sentiment response')
        c.execute('INSERT INTO sentiment VALUES(?,?,?,?,?) ON CONFLICT(author,region,period) DO UPDATE SET value=excluded.value,updated=excluded.updated',(user,region,period,value,now()))
    elif d.get('action')=='profile':
        bio,interests=d.get('bio',''),d.get('interests','')
        if not isinstance(bio,str) or not isinstance(interests,str) or len(bio)>1000 or len(interests)>240:raise ValueError('Invalid profile')
        c.execute('INSERT INTO analyst_profiles VALUES(?,?,?) ON CONFLICT(author) DO UPDATE SET bio=excluded.bio,interests=excluded.interests',(user,bio.strip(),interests.strip()))
    else:raise ValueError('Unknown community action')
def classify(title):
    t=title.lower()
    for topic,words in [('Inflation',('inflation','consumer price','producer price')),('Labour',('labour','labor','employment','earnings','wages')),('Trade',('trade','exports','imports')),('Public debt',('public sector finances','debt','borrowing')),('Real estate',('housing','house price','rental')),('Growth',('gdp','economic growth','gross domestic product','productivity','production','retail sales'))]:
        if any(w in t for w in words):return topic
    return None
def ons_releases(upcoming=True):
    def fetch():
        typ='type-upcoming' if upcoming else 'type-published';params={'release-type':typ,'sort':'release_date_asc' if upcoming else 'release_date_desc','limit':100,'highlight':'false'}
        url='https://api.beta.ons.gov.uk/v1/search/releases?'+urllib.parse.urlencode(params)
        d=json.loads(request(url));items=[]
        for r in d['releases']:
            desc=r.get('description',{});title=desc.get('title','');topic=classify(title);day=desc.get('release_date','');uri=r.get('uri','')
            if not topic or not re.fullmatch(r'\d{4}-\d{2}-\d{2}.*',day) or not uri.startswith('/') or uri.startswith('//') or desc.get('cancelled') or desc.get('postponed'):continue
            link='https://www.ons.gov.uk'+uri
            if upcoming:
                if day[:10]<datetime.now(timezone.utc).date().isoformat():continue
                items.append(dict(id='ons-live-'+hashlib.sha256(uri.encode()).hexdigest()[:16],day=day[:10],region='United Kingdom',topic=topic,title=title,source='ONS',url=link,provisional=not desc.get('finalised',False)))
            elif desc.get('published'):
                items.append(dict(title=title,region='United Kingdom',topics=[topic],date=day,source='ONS',url=link))
        return {'items':items,'fetched':now()}
    return cached('ons:'+str(upcoming),fetch,1800)

def cookie_token(headers):
    return next((x.strip()[5:] for x in headers.get('Cookie','').split(';') if x.strip().startswith('msid=')),None)

def auth(c,headers):
    user=sec.session_user(c,cookie_token(headers))
    if user and recovery.privileged_required(c,user) and (MFA_BOX is None or not recovery.enabled(c,user)):
        return None
    return user

def factor_attempt_allowed(c,user):
    # Shared account budget across login and authenticated step-up routes.
    return not recovery.enabled(c,user) or LIMITS.allow(('mfa_factor',user.casefold()),12,300)

def revoke_cookie(c,headers):
    token=cookie_token(headers)
    try: digest=sec.token_digest(token)
    except ValueError: return
    c.execute('DELETE FROM sessions WHERE token IN (?,?)',(token,digest))

def activate_credential_upgrade():
    # Called before the server accepts requests. Snapshot before any credential writes.
    if not CREDENTIAL_UPGRADE:return
    backup_database(DB)
    with transaction() as c:
        c.execute('BEGIN IMMEDIATE');sec.migrate_sessions(c)


def password_hash(p,salt): return hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(salt),300000).hex()

def state(c,user):
    posts=[dict(r) for r in mod.visible_posts(c)]
    for p in posts:
        p['chart']=json.loads(p['chart']) if p.get('chart') else None
        p['comments']=[dict(r) for r in mod.visible_comments(c,p['id'])]
        p['votes']=c.execute('SELECT COUNT(*) FROM votes WHERE post=?',(p['id'],)).fetchone()[0];p['voted']=bool(c.execute('SELECT 1 FROM votes WHERE post=? AND author=?',(p['id'],user)).fetchone())
    prefs=json.loads(c.execute('SELECT prefs FROM users WHERE name=?',(user,)).fetchone()[0]) if user else {}
    return {'user':user,'role':mod.role(c,user),'announcement':mod.announcement(c),'posts':posts,'prefs':prefs,'forecasts':[dict(r) for r in c.execute('SELECT * FROM forecasts')],'resolutions':[dict(r) for r in c.execute('SELECT * FROM resolutions')]}

class Handler(BaseHTTPRequestHandler):
    server_version="MacroScope"
    sys_version=""
    def setup(self):
        super().setup()
        self.connection.settimeout(20)
    def end_headers(self):
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Referrer-Policy','strict-origin-when-cross-origin')
        self.send_header('X-Robots-Tag','noindex, nofollow')
        self.send_header('Permissions-Policy','camera=(), microphone=(), geolocation=()')
        self.send_header('Content-Security-Policy',hardening.csp(ROOT,urllib.parse.urlparse(self.path).path))
        if MODE=='staging':self.send_header('Strict-Transport-Security','max-age=86400')
        super().end_headers()
    def staging_gate(self):
        if MODE != 'staging' or valid_gate(self.headers.get('Authorization'),STAGING_PASSWORD):return True
        self.send_response(401)
        self.send_header('WWW-Authenticate','Basic realm="MacroScope staging", charset="UTF-8"')
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Length','0');self.end_headers();return False
    def throttled(self):
        return self.sendjson({'error':'Too many requests; try again later.'},429)
    def sendjson(self,data,status=200,cookie=None):
        raw=json.dumps(data,ensure_ascii=False).encode();self.send_response(status);self.send_header('Content-Type','application/json; charset=utf-8');self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(raw)))
        if status==429:self.send_header('Retry-After','300')
        if cookie:self.send_header('Set-Cookie',cookie+('; Secure' if MODE=='staging' else ''))
        self.end_headers();self.wfile.write(raw)
    def send_page(self, raw, status=200, content_type='text/html; charset=utf-8', compressed=False, vary=False):
        self.send_response(status);self.send_header('Content-Type',content_type);self.send_header('Cache-Control','no-store')
        if vary:self.send_header('Vary','Accept-Encoding')
        if compressed:self.send_header('Content-Encoding','gzip')
        self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
    def do_GET(self):
        u=urllib.parse.urlparse(self.path);q=urllib.parse.parse_qs(u.query)
        if u.path=='/healthz':
            try:
                with closing(conn()) as c:c.execute('SELECT name FROM users LIMIT 1').fetchone()
                return self.sendjson({'status':'ok'})
            except sqlite3.Error:return self.sendjson({'status':'unavailable'},503)
        if not self.staging_gate():return
        try:
            if u.path=='/api/privacy':
                with transaction() as c:
                    user=auth(c,self.headers)
                    if not user:return self.sendjson({'error':'Sign in first.'},401)
                    return self.sendjson(privacy.status(c,user,SELF_SERVICE_ERASURE))
            if u.path=='/api/security':
                with transaction() as c:
                    user=auth(c,self.headers)
                    if not user:return self.sendjson({'error':'Sign in first.'},401)
                    return self.sendjson(recovery.status(c,user,MAIL,MFA_BOX))
            if u.path=='/api/mod':
                with transaction() as c:
                    user=auth(c,self.headers)
                    if not user:return self.sendjson({'error':'Sign in to MacroScope'},401)
                    data=mod.dashboard(c,user,q.get('q',[''])[0])
                    if data['role'] in ('admin','moderator'):data['sources']=econ.statuses(c)
                    if data['role']=='admin':data['privacyRequests']=privacy.rows(c,'SELECT id,name,kind,created FROM privacy_requests ORDER BY created LIMIT 100',())
                    return self.sendjson(data)
            if u.path=='/api/research/catalog':return self.sendjson(econ.catalog())
            if u.path=='/api/research':
                try:
                    with transaction() as c:return self.sendjson(econ.series(c,q.get('metric',['NY.GDP.MKTP.KD.ZG'])[0],q.get('countries',['GBR,USA'])[0].split(','),int(q.get('start',['2000'])[0]),int(q.get('end',['2025'])[0]),int(q.get('year',['2024'])[0])))
                except (ValueError,TypeError):return self.sendjson({'error':'Invalid research selection'},400)
            if u.path=='/robots.txt':return self.send_page(site.ROBOTS,content_type='text/plain; charset=utf-8')
            if u.path=='/sitemap.xml':return self.sendjson({'error':'Sitemap is disabled in private staging'},404)
            if u.path=='/favicon.svg':return self.send_page(site.static_bytes(ROOT/'favicon.svg'),content_type='image/svg+xml')
            if u.path in site.PAGES:
                if u.path=='/admin':
                    with transaction() as c:
                        if not auth(c,self.headers):return self.send_page(site.error_page(401),401)
                compressed=site.accepts_gzip(self.headers.get('Accept-Encoding',''))
                return self.send_page(site.static_bytes(ROOT/site.PAGES[u.path],compressed),compressed=compressed,vary=True)
            if u.path=='/api/state':
                with transaction() as c:self.sendjson(state(c,auth(c,self.headers)));return
            if u.path=='/api/indicators':
                region=q.get('region',['Global'])[0];topic=q.get('topic',['Growth'])[0]
                if region not in CODES or topic not in IND: return self.sendjson({'error':'Unsupported indicator'},400)
                return self.sendjson(indicators(region,topic))
            if u.path=='/api/news':
                try: base=news()
                except Exception: base={'items':[],'fetched':now(),'sourcesOnline':0,'sourcesTotal':len(FEEDS)}
                try:
                    ons=ons_releases(False);base={**base,'items':base['items']+ons['items'],'sourcesOnline':base['sourcesOnline']+1,'sourcesTotal':base['sourcesTotal']+1,'stale':base.get('stale',False) or ons.get('stale',False)}
                except Exception:base={**base,'sourcesTotal':base['sourcesTotal']+1}
                if not base['sourcesOnline']:raise ValueError('No live sources available')
                archive_store(base['items']);return self.sendjson(base)
            if u.path=='/api/calendar':return self.sendjson(ons_releases(True))
            if u.path=='/api/community':
                with transaction() as c:return self.sendjson(community(c))
            if u.path=='/api/profile':
                region=q.get('region',['United Kingdom'])[0]
                if region not in WB_CODES:return self.sendjson({'error':'Unsupported economy'},400)
                return self.sendjson(country_profile(region))
            if u.path=='/api/trade':
                region=q.get('region',['United States'])[0];year=int(q.get('year',['2024'])[0]);flow=q.get('flow',['X'])[0]
                if WB_CODES.get(region) not in TRADE_CODES or not 2009<=year<=2025 or flow not in ('X','M'):return self.sendjson({'error':'Unsupported trade selection'},400)
                return self.sendjson(trade(region,year,flow))
            if u.path=='/api/heatmap':
                ind=q.get('indicator',['growth'])[0];year=int(q.get('year',['2024'])[0])
                if ind not in MAP_IND or not 2000<=year<=2025:return self.sendjson({'error':'Unsupported selection'},400)
                return self.sendjson(heatmap(ind,year))
            if u.path=='/api/watch':
                ind=q.get('indicator',['growth'])[0];region=q.get('region',['United Kingdom'])[0]
                if ind not in MAP_IND or region not in WB_CODES:return self.sendjson({'error':'Unsupported selection'},400)
                return self.sendjson(watch(region,ind))
            if u.path=='/api/archive':
                try:return self.sendjson(archive_items(q))
                except (ValueError,TypeError):return self.sendjson({'error':'Invalid archive search or filters'},400)
            if u.path=='/api/production':
                region=q.get('region',['United Kingdom'])[0]
                if region not in WB_CODES:return self.sendjson({'error':'Unsupported economy'},400)
                return self.sendjson(production(region))

            if u.path.startswith('/api/'):return self.sendjson({'error':'Not found'},404)
            return self.send_page(site.error_page(404),404)
        except Exception:
            if u.path.startswith('/api/'):return self.sendjson({'error':'Source unavailable; try again later.'},503)
            return self.send_page(site.error_page(503),503)
    def do_POST(self):
        if not self.staging_gate():return
        path=urllib.parse.urlparse(self.path).path
        if urllib.parse.urlparse(self.path).path not in ('/api/action','/api/community','/api/mod','/api/security','/api/privacy'):
            return self.sendjson({'error':'Not found'},404)
        if MODE=='staging' and self.headers.get('Origin')!=ORIGIN:
            return self.sendjson({'error':'Invalid request origin'},403)
        try:
            if self.headers.get('Content-Type','').split(';')[0]!='application/json':return self.sendjson({'error':'JSON required'},415)
            n=int(self.headers.get('Content-Length',0));
            if n>65536:return self.sendjson({'error':'Request too large'},413)
            if n<=0:return self.sendjson({'error':'Invalid request length'},400)
            d=hardening.parse_json(self.rfile.read(n));
            if not isinstance(d,dict):return self.sendjson({'error':'JSON object required'},400)
            action=d.get('action')
            if not isinstance(action,str):return self.sendjson({'error':'Invalid action'},400)
            if path=='/api/community' and action not in ('sentiment','profile'):return self.sendjson({'error':'Invalid community action'},400)
            if not LIMITS.allow('writes',180,60):return self.throttled()
            if path=='/api/action' and action in ('signup','login'):
                name=d.get('name');pw=d.get('password')
                if not isinstance(name,str) or not isinstance(pw,str) or not re.fullmatch(r'[A-Za-z0-9_]{3,30}',name.strip()) or not 1<=len(pw.strip())<=128:return self.sendjson({'error':'Invalid username or password'},400)
                if not LIMITS.allow('auth',60,60) or not LIMITS.allow(('auth',name.strip().casefold()),8,60):return self.throttled()
                if action=='signup' and not LIMITS.allow('signup',20,300):return self.throttled()
            if path=='/api/privacy':
                if not LIMITS.allow('privacy',20,60):return self.throttled()
                with transaction() as c:
                    c.execute('BEGIN IMMEDIATE');user=auth(c,self.headers)
                    if not user:return self.sendjson({'error':'Sign in first.'},401)
                    if not LIMITS.allow(('privacy',user),5,300):return self.throttled()
                    if not factor_attempt_allowed(c,user):return self.throttled()
                    data,clear=privacy.handle(c,user,d,MFA_BOX,SELF_SERVICE_ERASURE)
                    c.commit()
                return self.sendjson(data,cookie='msid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0' if clear else None)
            if path=='/api/security':
                name=d.get('name','')
                if not isinstance(name,str) or len(name)>30:return self.sendjson({'error':'Invalid username'},400)
                if not LIMITS.allow('security',30,60):return self.throttled()
                with transaction() as c:
                    c.execute('BEGIN IMMEDIATE');user=auth(c,self.headers)
                    key=name.casefold() if action in ('reset_start','reset_finish') else user or ''
                    if not LIMITS.allow(('security',key),8,300):return self.throttled()
                    if action.endswith('_start') and not LIMITS.allow(('security_start',key),3,900):return self.throttled()
                    if action in ('verify_start','reset_start') and not LIMITS.allow('mail_requests',80,86400):return self.throttled()
                    if user and action not in ('reset_start','reset_finish') and not factor_attempt_allowed(c,user):return self.throttled()
                    data,delivery,clear=recovery.handle(c,user,d,MAIL,MFA_BOX)
                    c.commit()
                if delivery and not MAIL.enqueue(*delivery) and action=='verify_start':
                    return self.sendjson({'error':'Email delivery busy; request a new code later.'},503)
                return self.sendjson(data,cookie='msid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0' if clear else None)
            def txt(k,maxlen):
                v=d.get(k,'')
                if not isinstance(v,str):raise ValueError('Invalid '+k)
                v=v.strip()
                if not v or len(v)>maxlen:raise ValueError('Invalid '+k)
                return v
            with transaction() as c:
                c.execute('BEGIN IMMEDIATE')
                user=auth(c,self.headers);cookie=None
                if user and not LIMITS.allow(('user',user),60,60):return self.throttled()
                if path=='/api/mod':
                    # Check target enrolment before assigning privileged authority.
                    if recovery.policy_flags()[1]:
                        if action=='claim' and user:recovery.require_enrolled(c,user,MFA_BOX)
                        if action in ('promote','reinstate') and mod.role(c,user)=='admin':
                            target=d.get('target')
                            if isinstance(target,str) and (action=='promote' or c.execute("SELECT 1 FROM member_control WHERE name=? AND role IN ('admin','moderator')",(target,)).fetchone()):
                                recovery.require_enrolled(c,target,MFA_BOX)
                    mod.action(c,user,d)
                    if action=='claim':
                        # Claim is the only self-directed privilege elevation. Rotate the session.
                        token=secrets.token_urlsafe(32);stored=sec.token_digest(token) if CREDENTIAL_UPGRADE else token
                        c.execute('INSERT INTO sessions VALUES(?,?,?)',(stored,user,time.time()+86400*7))
                        cookie=f'msid={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800'
                    c.commit();return self.sendjson({'ok':True},cookie=cookie)
                if action in ('signup','login'):
                    name=txt('name',30);p=txt('password',128)
                    if action=='signup':
                        if c.execute('SELECT 1 FROM privacy_erasures WHERE lower(name)=lower(?)',(name,)).fetchone() or c.execute('SELECT 1 FROM users WHERE lower(name)=lower(?)',(name,)).fetchone():raise ValueError('Username already taken')
                        if CREDENTIAL_UPGRADE:salt,record=sec.new_record(d['password'])
                        else:
                            if len(p)<8:raise ValueError('Use a password of at least 8 characters.')
                            salt=secrets.token_hex(16);record=password_hash(p,salt)
                        try:c.execute('INSERT INTO users(name,salt,hash) VALUES(?,?,?)',(name,salt,record))
                        except sqlite3.IntegrityError:raise ValueError('Username already taken')
                    else:
                        r=c.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()
                        if not sec.verify(p,r):return self.sendjson({'error':'Incorrect username or password'},401)
                        if mod.role(c,name)=='suspended':return self.sendjson({'error':'Account suspended'},403)
                        if recovery.privileged_required(c,name) and (MFA_BOX is None or not recovery.enabled(c,name)):
                            return self.sendjson({'error':'Sign-in unavailable; contact platform support.'},403)
                        if recovery.enabled(c,name) and not d.get('factor'):
                            return self.sendjson({'error':'Enter your authenticator or one-time recovery code to continue.','code':'mfa_required'},401)
                        if not factor_attempt_allowed(c,name):return self.throttled()
                        if not recovery.factor(c,name,d.get('factor'),MFA_BOX):return self.sendjson({'error':'Incorrect authenticator or recovery code','code':'mfa_invalid'},401)
                        if CREDENTIAL_UPGRADE and not r['hash'].startswith(sec.PREFIX):
                            salt=secrets.token_hex(16);record=sec.PREFIX+sec.derive(p,salt,sec.ROUNDS)
                            c.execute('UPDATE users SET salt=?,hash=? WHERE name=?',(salt,record,name))
                    if mod.role(c,name)=='suspended':return self.sendjson({'error':'Account suspended'},403)
                    revoke_cookie(c,self.headers)
                    c.execute('DELETE FROM sessions WHERE expires<=?',(time.time(),))
                    token=secrets.token_urlsafe(32);stored=sec.token_digest(token) if CREDENTIAL_UPGRADE else token
                    c.execute('INSERT INTO sessions VALUES(?,?,?)',(stored,name,time.time()+86400*7));user=name;cookie=f'msid={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800'
                elif action=='logout':
                    revoke_cookie(c,self.headers);user=None;cookie='msid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0'
                elif not user:return self.sendjson({'error':'Sign in to participate'},401)
                elif action=='logout_all':
                    sec.revoke_all(c,user);user=None;cookie='msid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0'
                elif action=='change_password':
                    if not LIMITS.allow(('password_change',user),5,300):return self.throttled()
                    r=c.execute('SELECT * FROM users WHERE name=?',(user,)).fetchone()
                    if not factor_attempt_allowed(c,user):return self.throttled()
                    if not sec.verify(d.get('current'),r) or not recovery.factor(c,user,d.get('factor'),MFA_BOX):return self.sendjson({'error':'Incorrect password or authenticator/recovery code'},401)
                    salt,record=sec.new_record(d.get('new_password'))
                    # Never downgrade a migrated account, even with the upgrade flag off.
                    if not CREDENTIAL_UPGRADE and not r['hash'].startswith(sec.PREFIX):record=password_hash(d['new_password'],salt)
                    c.execute('UPDATE users SET salt=?,hash=? WHERE name=?',(salt,record,user))
                    for table in ('account_challenges','account_mfa_pending'):
                        c.execute('DELETE FROM '+table+' WHERE name=?',(user,))
                    sec.revoke_all(c,user);user=None;cookie='msid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0'
                elif urllib.parse.urlparse(self.path).path=='/api/community':
                    community_action(c,user,d);c.commit();return self.sendjson(community(c))
                elif action=='prefs':
                    p=hardening.preferences(d,REGIONS,TOPICS);c.execute('UPDATE users SET prefs=? WHERE name=?',(json.dumps(p),user))
                elif action=='post':
                    if not LIMITS.allow(('post',user),5,60):return self.throttled()
                    topic=txt('topic',50);region=txt('region',50)
                    if topic not in TOPICS or region not in REGIONS:raise ValueError('Invalid category')
                    c.execute('INSERT INTO posts(author,title,body,topic,region,created,chart) VALUES(?,?,?,?,?,?,?)',(user,txt('title',160),txt('body',5000),topic,region,now(),json.dumps(validate_chart(d['chart'])) if d.get('chart') else None))
                elif action in ('comment','vote'):
                    pid=d.get('id')
                    if type(pid) is not int or not 0<pid<2**63:raise ValueError('Invalid post ID')
                    if not c.execute('SELECT 1 FROM posts p LEFT JOIN post_control m ON p.id=m.id WHERE p.id=? AND COALESCE(m.hidden,0)=0',(pid,)).fetchone():raise ValueError('Post not found')
                    if action=='comment' and not LIMITS.allow(('comment',user),10,60):return self.throttled()
                    if action=='comment' and c.execute('SELECT 1 FROM post_control WHERE id=? AND locked=1',(pid,)).fetchone():raise ValueError('Discussion is locked')
                    if action=='comment':c.execute('INSERT INTO comments(post,author,body,created) VALUES(?,?,?,?)',(pid,user,txt('body',2000),now()))
                    elif c.execute('SELECT 1 FROM votes WHERE post=? AND author=?',(pid,user)).fetchone():c.execute('DELETE FROM votes WHERE post=? AND author=?',(pid,user))
                    else:c.execute('INSERT INTO votes VALUES(?,?)',(pid,user))
                elif action=='forecast':
                    question=txt('question',50);prob=d.get('probability')
                    if type(prob) is not int:raise ValueError('Invalid probability')
                    if question not in ('uk-cpi','world-gdp','us-gdp') or not 0<=prob<=100:raise ValueError('Invalid forecast')
                    if datetime.now(timezone.utc)>=datetime(2027,12,1,tzinfo=timezone.utc) or c.execute('SELECT 1 FROM resolutions WHERE question=?',(question,)).fetchone():raise ValueError('Forecasting is closed')
                    c.execute('INSERT INTO forecasts VALUES(?,?,?,?,?) ON CONFLICT(question,author) DO UPDATE SET probability=excluded.probability,reasoning=excluded.reasoning,updated=excluded.updated',(question,user,prob,txt('reasoning',2000),now()))
                else:raise ValueError('Unknown action')
                c.commit();self.sendjson(state(c,user),cookie=cookie)
        except infra.RateBackendUnavailable:self.sendjson({'error':'Rate-limit service unavailable; retry later.'},503)
        except PermissionError as e:self.sendjson({'error':str(e)},403)
        except ValueError as e:self.sendjson({'error':str(e)},400)
        except (KeyError,TypeError,OverflowError):self.sendjson({'error':'Invalid request fields'},400)
        except Exception:self.sendjson({'error':'Unexpected server error'},500)
def periodic_backups(stop, interval):
    while not stop.is_set():
        try:
            with transaction() as c:
                c.execute('BEGIN IMMEDIATE');privacy.cleanup(c)
            path=backup_database(DB)
            # Preserve the existing seven-snapshot policy. Migration pruning is opt-in.
            prune=os.getenv('MACROSCOPE_MIGRATION_BACKUP_PRUNE','0')
            if prune not in ('0','1'): raise RuntimeError('Invalid migration backup retention flag')
            report=retention(path.parent,path,enable_migration_prune=prune=='1')
            logging.info('SQLite backup retention: %s',report)
            logging.info('SQLite backup complete: %s',path.name)
        except Exception:
            logging.exception('SQLite backup failed')
        if stop.wait(interval):break

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--port',type=int,default=int(os.environ.get('PORT','8000')));p.add_argument('--backup',action='store_true');p.add_argument('--resolve',nargs=3,metavar=('QUESTION','OUTCOME','EVIDENCE'));args=p.parse_args()
    try:MODE,DB,STAGING_PASSWORD,ORIGIN=settings(ROOT)
    except ValueError as e:p.error(str(e))
    os.umask(0o077)
    if args.backup:
        print(backup_database(DB));raise SystemExit(0)
    flag=os.getenv('MACROSCOPE_CREDENTIAL_UPGRADE','0')
    if flag not in ('0','1'):p.error('MACROSCOPE_CREDENTIAL_UPGRADE must be 0 or 1')
    CREDENTIAL_UPGRADE=flag=='1'
    erase_flag=os.getenv('MACROSCOPE_SELF_SERVICE_ERASURE','0')
    if erase_flag not in ('0','1'):p.error('MACROSCOPE_SELF_SERVICE_ERASURE must be 0 or 1')
    SELF_SERVICE_ERASURE=erase_flag=='1'
    engine=os.getenv('MACROSCOPE_HTTP_ENGINE','asgi')
    if engine not in ('asgi','legacy') or (engine=='legacy' and MODE=='staging'):p.error('Use ASGI in staging; legacy is local only')
    try:
        workers=infra.worker_count(os.environ)
        if not args.resolve:LIMITS=infra.configure_limits(LIMITS,os.environ)
    except ValueError as e:p.error(str(e))
    init()
    if not args.resolve:
        with transaction() as c:MAIL,MFA_BOX=recovery.configure(c)
        activate_credential_upgrade()
    if args.resolve:
        q,o,e=args.resolve
        if q not in ('uk-cpi','world-gdp','us-gdp') or o not in ('0','1') or not e.startswith('https://'):p.error('Use a known question, 0 or 1, and an HTTPS official evidence URL')
        with transaction() as c:c.execute('INSERT INTO resolutions VALUES(?,?,?)',(q,int(o),e))
    else:
        logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s')
        host='0.0.0.0' if MODE=='staging' else '127.0.0.1'
        stop=threading.Event()
        if MODE=='staging':
            threading.Thread(target=periodic_backups,args=(stop,86400),daemon=True).start()
            threading.Thread(target=econ.collect,args=(stop,conn,lambda url:request(url,timeout=20),news,ons_releases,archive_store),daemon=True).start()
        print(f'MacroScope {MODE}: starting {engine} on {host}:{args.port}',flush=True)
        try:
            if engine=='asgi':infra.serve(Handler,host,args.port,workers)
            else:
                with ThreadingHTTPServer((host,args.port),Handler) as httpd:httpd.serve_forever()
        finally:stop.set()
