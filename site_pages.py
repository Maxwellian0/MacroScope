"""Static private-staging pages and safe asset compression."""
import gzip
from functools import lru_cache
from html import escape
from urllib.parse import urlsplit
from xml.sax.saxutils import escape as xml_escape

ROBOTS=b'User-agent: *\nDisallow: /\n'
PAGES={'/':'index.html','/research':'research.html','/admin':'admin.html','/policies':'policies.html'}
PUBLIC_PATHS=('/','/research','/policies')

def accepts_gzip(header):
    choices={}
    for item in header.split(','):
        name,*params=item.strip().lower().split(';')
        quality=1.0
        for param in params:
            key,_,value=param.strip().partition('=')
            if key=='q':
                try: quality=float(value)
                except ValueError: quality=0
        choices[name]=quality if 0<=quality<=1 else 0
    return choices.get('gzip',choices.get('*',0))>0

@lru_cache(maxsize=12)
def static_bytes(path, compressed=False):
    raw=path.read_bytes()
    return gzip.compress(raw,mtime=0) if compressed else raw

def error_page(code):
    title,body={401:('Sign in required','Sign into MacroScope from the homepage before opening this page.'),404:('Page not found','The page may have moved. Return to the workspace to find the section you need.'),503:('Temporarily unavailable','The server or an external data source is temporarily unavailable. Please try again.')}.get(code,('Request unavailable','Return to the workspace and try again.'))
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>MacroScope — '+escape(title)+'</title><style>body{background:#0c1415;color:#e9f2ee;font:18px/1.6 system-ui;margin:0;padding:10vw}a{color:#a3f1bc}a:focus-visible{outline:2px solid #a3f1bc}main{max-width:650px;margin:auto}</style></head><body><main><p>MacroScope · '+str(code)+'</p><h1>'+escape(title)+'</h1><p>'+escape(body)+'</p><a href="/">Return to MacroScope</a></main></body></html>').encode()

def public_sitemap(origin):
    # Prepared for a future approved public release; never served in staging.
    parsed=urlsplit(origin)
    if parsed.scheme!='https' or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ('','/') or parsed.query or parsed.fragment: raise ValueError('Invalid public HTTPS origin')
    base=origin.rstrip('/')
    return ('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'+''.join('<url><loc>'+xml_escape(base+p)+'</loc></url>' for p in PUBLIC_PATHS)+'</urlset>').encode()
