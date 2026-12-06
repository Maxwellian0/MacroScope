"""Beta.5 narrow security helpers: strict request decoding, cohort privacy, CSP."""
import base64
import hashlib
import json
import re
from functools import lru_cache


def parse_json(raw):
    def reject_constant(_):
        raise ValueError('Invalid JSON')
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:raise ValueError('Invalid JSON')
            result[k]=v
        return result
    def validate(value,depth=0):
        if depth>32:raise ValueError('Invalid JSON')
        if isinstance(value,str):
            value.encode('utf-8','strict')
            if '\x00' in value:raise ValueError('Invalid JSON')
        elif isinstance(value,dict):
            for k,v in value.items():validate(k,depth+1);validate(v,depth+1)
        elif isinstance(value,list):
            for x in value:validate(x,depth+1)
        elif isinstance(value,float):
            import math
            if not math.isfinite(value):raise ValueError('Invalid JSON')
    try:
        data=json.loads(raw.decode('utf-8','strict'),object_pairs_hook=unique,parse_constant=reject_constant)
        validate(data)
        return data
    except (ValueError,UnicodeError,RecursionError,OverflowError):
        raise ValueError('Invalid JSON') from None


def preferences(data,regions,topics):
    result={}
    for key,allowed in (('regions',regions),('topics',topics)):
        values=data.get(key,[])
        if not isinstance(values,list) or len(values)>len(allowed) or any(not isinstance(v,str) or v not in allowed for v in values):
            raise ValueError('Invalid preferences')
        result[key]=list(dict.fromkeys(values))
    return result


def sentiment_counts(c,cutoff,minimum=5):
    rows=c.execute('''SELECT region,period,COUNT(*) n,
        SUM(CASE WHEN value=-1 THEN 1 ELSE 0 END) pessimistic,
        SUM(CASE WHEN value=0 THEN 1 ELSE 0 END) neutral,
        SUM(CASE WHEN value=1 THEN 1 ELSE 0 END) optimistic
        FROM sentiment WHERE updated>=? AND value IN (-1,0,1)
        GROUP BY region,period HAVING COUNT(*)>=? ORDER BY region,period''',(cutoff,minimum))
    return [{'region':r[0],'period':r[1],'count':r[2],'counts':[r[3],r[4],r[5]]} for r in rows]


@lru_cache(maxsize=4)
def script_hashes(path):
    # HTML tokenization normalizes CRLF/CR to LF. The bundled pages have inline scripts only.
    raw=path.read_text(encoding='utf-8')
    scripts=re.findall(r'<script(?:\s[^>]*)?>(.*?)</script>',raw,re.S|re.I)
    return ' '.join("'sha256-"+base64.b64encode(hashlib.sha256(s.encode('utf-8')).digest()).decode('ascii')+"'" for s in scripts)


def csp(root,path):
    # The homepage still uses inline event-handler attributes. Do not claim strict CSP there.
    scripts="'unsafe-inline'" if path=='/' else script_hashes(root/({'/admin':'admin.html','/research':'research.html'}[path])) if path in ('/admin','/research') else "'none'"
    return ("default-src 'self'; script-src "+scripts+"; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
