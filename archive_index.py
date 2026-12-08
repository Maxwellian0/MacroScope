"""Bounded metadata archive queries. No network access or historical import."""
import re
from datetime import date
import json

MAX_PAGE=100
MAX_OFFSET=1000000
ALIASES={'United Kingdom':'UK Britain British','United States':'US USA America American','Euro area':'Eurozone Europe','South Korea':'Republic of Korea','Global':'World worldwide'}
REGION="json_extract(payload,'$.region')"
SOURCE="json_extract(payload,'$.source')"

def init(c):
    # Keep the original archive table and all row IDs. Only additive indexes.
    c.execute('CREATE INDEX IF NOT EXISTS archive_published_idx ON archive(published DESC,url)')
    c.execute("CREATE INDEX IF NOT EXISTS archive_source_idx ON archive(json_extract(payload,'$.source'),published DESC)")
    c.execute("CREATE INDEX IF NOT EXISTS archive_region_idx ON archive(json_extract(payload,'$.region'),published DESC)")
    new=c.execute("SELECT 1 FROM sqlite_master WHERE name='archive_fts'").fetchone() is None
    c.execute("CREATE VIRTUAL TABLE IF NOT EXISTS archive_fts USING fts5(search_text, tokenize='unicode61 remove_diacritics 2')")
    def searchable(prefix):
        p=prefix+'payload'
        fields=[f"coalesce(json_extract({p},'$.{k}'),'')" for k in ('title','summary','source','region','topics')]
        aliases='CASE '+f"json_extract({p},'$.region') "+' '.join("WHEN '"+k+"' THEN '"+v+"'" for k,v in ALIASES.items())+" ELSE '' END"
        return " || ' ' || ".join(fields+[aliases])
    for name,event,body in [
        ('archive_fts_insert','INSERT',f'INSERT INTO archive_fts(rowid,search_text) VALUES(new.rowid,{searchable("new.")});'),
        ('archive_fts_delete','DELETE','DELETE FROM archive_fts WHERE rowid=old.rowid;'),
        ('archive_fts_update','UPDATE',f'DELETE FROM archive_fts WHERE rowid=old.rowid; INSERT INTO archive_fts(rowid,search_text) VALUES(new.rowid,{searchable("new.")});')]:
        c.execute(f'CREATE TRIGGER IF NOT EXISTS {name} AFTER {event} ON archive BEGIN {body} END')
    if new:
        c.execute(f'INSERT INTO archive_fts(rowid,search_text) SELECT rowid,{searchable("")} FROM archive')

def page(c,params=None,history=False):
    params=params or {}
    def value(key,default='',max_len=200):
        v=params.get(key,[default])
        if not isinstance(v,list) or len(v)!=1 or not isinstance(v[0],str) or len(v[0])>max_len:
            raise ValueError('Invalid archive filter')
        return v[0].strip()
    def integer(key,default,low,high):
        v=int(value(key,str(default),12))
        if not low<=v<=high:raise ValueError('Invalid archive pagination')
        return v
    limit=integer('limit',50,1,MAX_PAGE);offset=integer('offset',0,0,MAX_OFFSET)
    query=value('q');source=value('source',max_len=120);region=value('region',max_len=120);topic=value('topic',max_len=120)
    start=value('from',max_len=10);end=value('to',max_len=10)
    for d in (start,end):
        if d and date.fromisoformat(d).isoformat()!=d:raise ValueError('Invalid date')
    if start and end and start>end:raise ValueError('Invalid date range')
    sort=value('sort','newest',12)
    if sort not in ('newest','oldest'):raise ValueError('Invalid archive sort')
    where=[];args=[]
    if query:
        terms=re.findall(r'[^\W_]+',query,re.UNICODE)
        if not terms or len(terms)>16:raise ValueError('Enter between 1 and 16 search words')
        # User text is tokenised, then quoted. FTS operators are never interpolated from user input.
        expression=' AND '.join('"'+t+'"'+('*' if len(t)>2 else '') for t in terms)
        where.append('archive.rowid IN (SELECT rowid FROM archive_fts WHERE archive_fts MATCH ?)');args.append(expression)
    for field,val in ((SOURCE,source),(REGION,region)):
        if val:where.append(field+'=?');args.append(val)
    if topic:
        where.append("EXISTS (SELECT 1 FROM json_each(archive.payload,'$.topics') WHERE value=?)");args.append(topic)
    if start:where.append('published>=?');args.append(start)
    if end:where.append('substr(published,1,10)<=?');args.append(end)
    condition=' WHERE '+' AND '.join(where) if where else ''
    direction='DESC' if sort=='newest' else 'ASC'
    # Main archive wins if a historical URL is already present. No writes to either DB.
    if history:
        historical_condition=condition.replace('FROM archive_fts','FROM history.archive_fts')
        historical_condition+=(' AND ' if historical_condition else ' WHERE ')+'archive.url NOT IN (SELECT key FROM main_keys WHERE key IS NOT NULL)'
        prefix='WITH main_keys AS MATERIALIZED (SELECT DISTINCT history_key(url) AS key FROM main.archive),'
        matching=prefix+' matches AS (SELECT url,payload,published FROM main.archive AS archive'+condition+' UNION ALL SELECT url,payload,published FROM history.archive AS archive'+historical_condition+') '
        all_rows=prefix+' combined AS (SELECT url,payload,published,0 historical FROM main.archive UNION ALL SELECT url,payload,published,1 historical FROM history.archive WHERE url NOT IN (SELECT key FROM main_keys WHERE key IS NOT NULL)) '
        bindings=args+args
        total=c.execute(matching+'SELECT count(*) FROM matches',bindings).fetchone()[0]
        rows=c.execute(matching+'SELECT payload FROM matches ORDER BY published '+direction+',url '+direction+' LIMIT ? OFFSET ?',bindings+[limit,offset]).fetchall()
        coverage=c.execute(all_rows+"SELECT count(*),min(nullif(substr(published,1,10),'')),max(nullif(substr(published,1,10),'')),coalesce(sum(historical),0) FROM combined").fetchone()
        sources=[r[0] for r in c.execute(all_rows+"SELECT DISTINCT "+SOURCE+" FROM combined WHERE "+SOURCE+" IS NOT NULL ORDER BY "+SOURCE+" LIMIT 500")]
    else:
        total=c.execute('SELECT count(*) FROM archive'+condition,args).fetchone()[0]
        rows=c.execute('SELECT payload FROM archive'+condition+' ORDER BY published '+direction+',url '+direction+' LIMIT ? OFFSET ?',args+[limit,offset]).fetchall()
        coverage=c.execute("SELECT count(*),min(nullif(substr(published,1,10),'')),max(nullif(substr(published,1,10),'')),0 FROM archive").fetchone()
        sources=[r[0] for r in c.execute("SELECT DISTINCT "+SOURCE+" FROM archive WHERE "+SOURCE+" IS NOT NULL ORDER BY "+SOURCE+" LIMIT 500")]
    next_offset=offset+len(rows)
    return {'items':[json.loads(r[0]) for r in rows],'total':total,'limit':limit,'offset':offset,
            'nextOffset':next_offset if next_offset<total and next_offset<=MAX_OFFSET else None,
            'coverage':{'total':coverage[0],'earliest':coverage[1],'latest':coverage[2],'sources':sources,'historical':coverage[3]}}
