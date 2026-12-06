"""Synthetic CI fixture and HTTP verification for the mounted-volume container.
Run only inside an isolated disposable CI container with network=none.
Never point this at a real volume or use real secrets.
"""
import base64
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
from http.client import HTTPConnection
from contextlib import closing

DATA = Path('/data')
PASSWORD = 'synthetic-ci-fixture-password-123456'
ORIGIN = 'https://staging.example.test'
ACCOUNT_PASSWORD = 'synthetic-ci-account-password'
TOKEN = 'A'*43


def seed_fixture(data):
    import server as s
    import account_security as sec
    assert os.geteuid() == 0
    assert not any(data.iterdir()), 'Never seed a nonempty volume'
    s.DB = data/'macroscope.db'
    # Use the current schema to construct fixture, then remove the newly added
    # beta.2.1 and beta.3 tables to emulate the existing beta.2 database.
    s.init()
    salt, record = sec.new_record(ACCOUNT_PASSWORD)
    with s.transaction() as c:
        c.execute('INSERT INTO users(name,salt,hash) VALUES(?,?,?)', ('synthetic_admin',salt,record))
        c.execute("INSERT INTO member_control(name,role) VALUES('synthetic_admin','admin')")
        c.execute('INSERT INTO sessions VALUES(?,?,?)',(sec.token_digest(TOKEN),'synthetic_admin',time.time()+3600))
        c.execute('INSERT INTO posts(author,title,body,topic,region,created) VALUES(?,?,?,?,?,?)',('synthetic_admin','Synthetic research','Fixture','Growth','Global',s.now()))
        c.execute('INSERT INTO forecasts VALUES(?,?,?,?,?)',('uk-cpi','synthetic_admin',65,'Fixture',s.now()))
        c.execute('INSERT INTO econ_observations VALUES(?,?,?,?)',('NY.GDP.MKTP.CD','GBR',2020,1234.0))
        for t in ('account_emails','account_challenges','account_mfa','account_mfa_pending','account_recovery_codes','privacy_settings','privacy_requests','privacy_erasures'):
            c.execute(f'DROP TABLE {t}')
    s.backup_database(s.DB)
    assert s.DB.stat().st_uid == 0
    print('Seeded synthetic root-owned beta.2 fixture',flush=True)


def seed():
    assert DATA.is_mount()
    os.umask(0o077)
    seed_fixture(DATA)


def request(path, gate=True, cookie=None, body=None, port=8080):
    c = HTTPConnection('127.0.0.1',port,timeout=3)
    h = {'Origin':ORIGIN}
    if gate:h['Authorization']='Basic '+base64.b64encode(('staging:'+PASSWORD).encode()).decode()
    if cookie:h['Cookie']=cookie
    if body is not None:h['Content-Type']='application/json'
    try:
        c.request('GET' if body is None else 'POST',path, None if body is None else json.dumps(body),h)
        r=c.getresponse(); return r.status, dict((k.lower(),v) for k,v in r.getheaders()),r.read()
    finally:c.close()


def check():
    assert os.getuid() == 10001 and os.getgid() == 10001
    for _ in range(40):
        try:
            if request('/healthz',gate=False)[0]==200:break
        except OSError:pass
        time.sleep(1)
    else:raise AssertionError('Migrated service failed healthcheck')
    status=dict(l.split(':',1) for l in Path('/proc/1/status').read_text().splitlines() if ':' in l)
    for k in ('Uid','Gid'):assert status[k].split()==['10001']*4, (k,status[k])
    for k in ('CapEff','CapPrm','CapInh','CapAmb'):assert int(status[k].strip(),16)==0
    assert status['NoNewPrivs'].strip()=='1'
    assert request('/',gate=False)[0]==401
    assert request('/api/state',gate=False)[0]==401
    code,_,raw=request('/api/state',cookie='msid='+TOKEN)
    assert code==200
    state=json.loads(raw)
    assert state['role']=='admin' and state['user']=='synthetic_admin'
    assert state['posts'][0]['title']=='Synthetic research' and state['forecasts'][0]['probability']==65
    code,h,_=request('/api/action',body={'action':'login','name':'synthetic_admin','password':ACCOUNT_PASSWORD})
    assert code==200 and 'Secure' in h['set-cookie'] and 'HttpOnly' in h['set-cookie']
    cookie=h['set-cookie'].split(';')[0]
    assert json.loads(request('/api/mod',cookie=cookie)[2])['role']=='admin'
    assert request('/api/action',cookie=cookie,body={'action':'post','title':'Non-root write','body':'Fixture','topic':'Growth','region':'Global'})[0]==200
    snapshots=list((DATA/'backups').glob('pre-ownership-*.db'))
    assert len(snapshots)==1
    with closing(sqlite3.connect(snapshots[0].as_uri()+'?mode=ro&immutable=1',uri=True)) as c:
        assert c.execute('PRAGMA integrity_check').fetchall()==[('ok',)]
        assert c.execute('SELECT role FROM member_control').fetchone()==('admin',)
        assert not c.execute("SELECT 1 FROM sqlite_master WHERE name='account_mfa'").fetchone()
    with closing(sqlite3.connect((DATA/'macroscope.db').as_uri()+'?mode=ro',uri=True)) as c:
        assert c.execute('PRAGMA integrity_check').fetchall()==[('ok',)]
        assert c.execute('SELECT COUNT(*) FROM posts').fetchone()==(2,)
        assert c.execute("SELECT value FROM econ_observations WHERE metric='NY.GDP.MKTP.CD' AND country='GBR' AND year=2020").fetchone()==(1234.0,)
        assert c.execute('SELECT COUNT(*) FROM account_mfa').fetchone()==(0,)
        assert c.execute('SELECT COUNT(*) FROM privacy_requests').fetchone()==(0,)
    for p in (DATA, DATA/'backups', DATA/'macroscope.db', snapshots[0]):
        assert p.stat().st_uid == 10001 and p.stat().st_gid == 10001
    print('Mounted-volume migration: health, non-root PID 1, no capabilities, staging gate, previous session, admin login, content, new write and snapshots passed')

if __name__=='__main__':
    {'seed':seed,'check':check}[sys.argv[1]]()
