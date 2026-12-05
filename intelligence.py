"""Persistent World Bank WDI observations; collection is independent of visits."""
import json
import math
import time
import logging
from urllib.error import HTTPError, URLError
from datetime import datetime, timezone
from contextlib import closing

COUNTRIES = dict(zip('GBR USA CHN IND JPN CAN BRA AUS ZAF DEU FRA MEX IDN NGA SAU KOR ITA ESP VNM PHL THA MYS BGD PAK KEN ETH GHA EGY MAR COL PER CHL ARG TUR POL ROU'.split(), 'United Kingdom|United States|China|India|Japan|Canada|Brazil|Australia|South Africa|Germany|France|Mexico|Indonesia|Nigeria|Saudi Arabia|South Korea|Italy|Spain|Vietnam|Philippines|Thailand|Malaysia|Bangladesh|Pakistan|Kenya|Ethiopia|Ghana|Egypt|Morocco|Colombia|Peru|Chile|Argentina|Türkiye|Poland|Romania'.split('|')))
# Comparable within each metric only; GDP and sector levels use real 2015 USD.
METRICS = {
    'NY.GDP.MKTP.KD': ('Real GDP', 'constant 2015 US$', 'Output'),
    'NY.GDP.MKTP.KD.ZG': ('Real GDP growth', '% annual', 'Growth'),
    'NY.GDP.PCAP.KD': ('Real GDP per capita', 'constant 2015 US$ per person', 'Output'),
    'FP.CPI.TOTL.ZG': ('Consumer price inflation', '% annual', 'Macro'),
    'SL.UEM.TOTL.ZS': ('Unemployment (modelled ILO estimate)', '% of labour force', 'Macro'),
    'NV.AGR.TOTL.KD': ('Agriculture, forestry and fishing value added', 'constant 2015 US$', 'Output'),
    'NV.IND.TOTL.KD': ('Industry including construction value added', 'constant 2015 US$', 'Output'),
    'NV.IND.MANF.KD': ('Manufacturing value added (subset of industry)', 'constant 2015 US$', 'Output'),
    'NV.SRV.TOTL.KD': ('Services value added', 'constant 2015 US$', 'Output'),
    'NV.AGR.TOTL.KD.ZG': ('Agriculture value added growth', '% annual', 'Growth'),
    'NV.IND.MANF.KD.ZG': ('Manufacturing value added growth', '% annual', 'Growth'),
    'NV.SRV.TOTL.KD.ZG': ('Services value added growth', '% annual', 'Growth'),
    'TX.VAL.TECH.MF.ZS': ('High-technology exports', '% of manufactured exports', 'Market proxy'),
    'BX.GSR.CCIS.ZS': ('ICT service exports', '% of service exports', 'Market proxy'),
    'EG.FEC.RNEW.ZS': ('Renewable energy consumption', '% of final energy use', 'Market proxy'),
    'IT.NET.USER.ZS': ('Individuals using the Internet', '% of population', 'Market proxy'),
    'FS.AST.PRVT.GD.ZS': ('Domestic credit to private sector', '% of GDP', 'Market proxy'),
    'NE.EXP.GNFS.ZS': ('Exports of goods and services', '% of GDP', 'Market proxy'),
}
START = 1990
STALE = 3 * 86400


def init(c):
    c.executescript('''CREATE TABLE IF NOT EXISTS econ_observations(metric TEXT, country TEXT, year INTEGER, value REAL NOT NULL, PRIMARY KEY(metric,country,year));
    CREATE TABLE IF NOT EXISTS econ_sources(key TEXT PRIMARY KEY, attempted REAL NOT NULL, successful REAL, provider_updated TEXT, status TEXT NOT NULL, detail TEXT NOT NULL);''')


def request_page(request, url):
    # Only retry transient transport/server failures; never retry access denials here.
    for attempt in range(3):
        try:
            return request(url)
        except HTTPError as exc:
            if exc.code not in (502, 503, 504) or attempt == 2: raise
        except (TimeoutError, ConnectionError, URLError):
            if attempt == 2: raise
        time.sleep(2 ** attempt)


def fetch_series(code, request, end):
    if code not in METRICS: raise ValueError('Unknown metric')
    url = 'https://api.worldbank.org/v2/country/' + ';'.join(COUNTRIES) + '/indicator/' + code + f'?source=2&format=json&date={START}:{end}&per_page=500&ctrycode=y'
    seen = set(); points = []; total = pages = None; updated = ''
    for page in range(1, 21):
        data = json.loads(request_page(request, url + f'&page={page}'))
        if not isinstance(data,list) or len(data)!=2 or not isinstance(data[0],dict) or not isinstance(data[1],list): raise ValueError('Invalid WDI response')
        meta, rows = data
        n, count = int(meta['pages']), int(meta['total'])
        if not 1<=n<=20 or not 1<=count<=len(COUNTRIES)*(end-START+1) or int(meta.get('page',1))!=page: raise ValueError('Invalid WDI pagination')
        if page==1: pages,total,updated=n,count,str(meta.get('lastupdated') or '')[:32]
        elif (n,count,str(meta.get('lastupdated') or '')[:32])!=(pages,total,updated): raise ValueError('WDI changed during collection')
        for row in rows:
            country, year, value = row['countryiso3code'], int(row['date']), row['value']
            if country not in COUNTRIES or not START<=year<=end or row['indicator']['id']!=code or (country,year) in seen: raise ValueError('Unexpected WDI observation')
            seen.add((country,year))
            if value is None: continue
            if type(value) not in (int,float) or not math.isfinite(value): raise ValueError('Invalid WDI value')
            points.append((code,country,year,value))
        if page==pages: break
    if len(seen)!=total or not points: raise ValueError('Incomplete or empty WDI response')
    return points, updated


def error_kind(exc):
    if isinstance(exc,HTTPError): return f'HTTP {exc.code}'
    if isinstance(exc,URLError): return 'Network '+type(exc.reason).__name__
    if isinstance(exc,ValueError) and str(exc) in {'Invalid WDI response','Invalid WDI pagination','WDI changed during collection','Unexpected WDI observation','Invalid WDI value','Incomplete or empty WDI response','Not an RSS or Atom feed','No usable feed items','No feeds reachable'}: return str(exc)
    return type(exc).__name__


def mark(c,key,status,detail='',updated=None):
    stamp=time.time()
    c.execute('''INSERT INTO econ_sources VALUES(?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET attempted=excluded.attempted,successful=COALESCE(excluded.successful,econ_sources.successful),provider_updated=COALESCE(excluded.provider_updated,econ_sources.provider_updated),status=excluded.status,detail=excluded.detail''',(key,stamp,stamp if status=='ok' else None,updated,status,detail))


def refresh(conn, request, code, end=None):
    try:
        points,updated=fetch_series(code,request,end or datetime.now(timezone.utc).year)
        with closing(conn()) as c,c:
            c.execute('DELETE FROM econ_observations WHERE metric=?',(code,))
            c.executemany('INSERT INTO econ_observations VALUES(?,?,?,?)',points)
            mark(c,code,'ok',f'{len(points)} observations',updated)
        logging.info('WDI collection complete: %s (%s observations)',code,len(points))
        return True
    except Exception as exc:
        detail=error_kind(exc)
        with closing(conn()) as c,c: mark(c,code,'failed',detail+'; last successful observations retained')
        logging.warning('WDI collection failed: %s (%s)',code,detail)
        return False


def due(conn,key,interval):
    with closing(conn()) as c:
        row=c.execute('SELECT attempted,status FROM econ_sources WHERE key=?',(key,)).fetchone()
    return not row or time.time()-row[0]>=(min(interval,900) if row[1]=='failed' else interval)


def refresh_news(conn,news,ons,archive_store):
    ok=0; total=0; details=[]
    try:
        data=news(); archive_store(data['items'])
        total+=data['sourcesTotal']; ok+=0 if data.get('stale') else data['sourcesOnline']
        details.append(f"RSS: {data['sourcesOnline']}/{data['sourcesTotal']}"+(' cached' if data.get('stale') else ''))
        details.extend(data.get('sourceErrors',[]))
    except Exception as exc:
        total+=1; details.append('RSS unavailable: '+error_kind(exc))
    total+=1
    try:
        extra=ons(False); archive_store(extra['items'])
        if not extra.get('stale'): ok+=1; details.append('ONS: ok')
        else: details.append('ONS: cached')
    except Exception as exc: details.append('ONS: '+error_kind(exc))
    status='ok' if ok==total else 'partial' if ok else 'failed'
    detail='; '.join(details)[:2000]
    with closing(conn()) as c,c: mark(c,'news',status,detail)
    logging.info('News archive collection: %s (%s)',status,detail)
    return status


def collect(stop,conn,request,news,ons,archive_store):
    if stop.wait(5): return
    # Retry failures immediately after a repaired deployment; do not invalidate good snapshots.
    with closing(conn()) as c,c: c.execute("UPDATE econ_sources SET attempted=0 WHERE status IN ('failed','partial')")
    while not stop.is_set():
        try:
            if due(conn,'news',1800): refresh_news(conn,news,ons,archive_store)
            for code in METRICS:
                if stop.is_set(): return
                if due(conn,code,86400):
                    refresh(conn,request,code)
                    if stop.wait(1): return
        except Exception: logging.exception('Economic collection cycle failed')
        if stop.wait(300): return


def statuses(c):
    stored={r['key']:dict(r) for r in c.execute('SELECT * FROM econ_sources')}
    result=[]
    for key in [*METRICS,'news']:
        r=stored.get(key,{'key':key,'attempted':None,'successful':None,'provider_updated':None,'status':'pending','detail':'Not collected yet'})
        result.append({**r,'label':METRICS[key][0] if key in METRICS else 'Official news archive','stale':not r['successful'] or time.time()-r['successful']> (3600 if key=='news' else STALE) or r['status']!='ok'})
    return result


def catalog():
    return {'countries':COUNTRIES,'metrics':{k:{'label':v[0],'unit':v[1],'group':v[2],'url':'https://data.worldbank.org/indicator/'+k} for k,v in METRICS.items()},'start':START,'end':datetime.now(timezone.utc).year}


def series(c,code,countries,start,end,rank_year):
    if code not in METRICS or not 1<=len(countries)<=6 or len(set(countries))!=len(countries) or any(x not in COUNTRIES for x in countries) or not START<=start<=end<=datetime.now(timezone.utc).year or not start<=rank_year<=end: raise ValueError('Invalid research selection')
    out={country:{} for country in countries}
    for r in c.execute('SELECT country,year,value FROM econ_observations WHERE metric=? AND year BETWEEN ? AND ?',(code,start,end)):
        if r['country'] in out: out[r['country']][str(r['year'])]=r['value']
    ranking=[dict(r) for r in c.execute('SELECT country,value FROM econ_observations WHERE metric=? AND year=? ORDER BY value DESC,country',(code,rank_year))]
    source=next(x for x in statuses(c) if x['key']==code)
    return {'series':out,'ranking':ranking,'source':source,'metric':catalog()['metrics'][code],'rankYear':rank_year,'kind':'Historical provider data; some series include estimates. No forecasts.'}
