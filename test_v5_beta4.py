"""Bounded ASGI, cache, and shared limiter tests; no real user or live service."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
import secrets
import threading
import time
import unittest
from unittest.mock import patch
import infrastructure as infra
import server as s
import test_v5_staging as base

class FakeSharedRedis:
    # Models the contract only; real Lua/Redis tested separately in CI.
    def __init__(self):self.data={};self.lock=threading.Lock();self.failed=False
    def eval(self,script,n,key,limit,seconds):
        assert script==infra.LUA and n==1
        with self.lock:
            if self.failed:raise OSError('synthetic outage')
            value,expiry=self.data.get(key,(0,0))
            now=time.monotonic()
            if expiry<=now:value,expiry=0,now+seconds
            if value>=limit:return 0
            self.data[key]=(value+1,expiry);return 1

class InfrastructureTests(unittest.TestCase):
    def test_configuration(self):
        local=s.sec.Limits();self.assertIs(infra.configure_limits(local,{}),local)
        for env in ({'MACROSCOPE_RATE_BACKEND':'invalid'},{'MACROSCOPE_RATE_BACKEND':'redis'}, {'MACROSCOPE_REDIS_URL':'redis://localhost'}, {'MACROSCOPE_RATE_BACKEND':'redis','MACROSCOPE_REDIS_URL':'redis://example.com:6379'}, {'MACROSCOPE_RATE_BACKEND':'redis','MACROSCOPE_REDIS_URL':'rediss://user:password@localhost/?ssl_cert_reqs=none'}):
            with self.assertRaises(ValueError):infra.configure_limits(local,env)
        self.assertEqual(infra.worker_count({}),8)
        for raw in ('0','100','abc','-1'):
            with self.assertRaises(ValueError):infra.worker_count({'MACROSCOPE_REQUEST_WORKERS':raw})
    def test_shared_quota_and_fail_closed(self):
        store=FakeSharedRedis();a=infra.RedisLimits(store);b=infra.RedisLimits(store)
        with ThreadPoolExecutor(max_workers=8) as ex:
            results=list(ex.map(lambda i:(a if i%2 else b).allow(('auth','fixture'),8,60),range(64)))
        self.assertEqual(sum(results),8);self.assertTrue(b.allow(('auth','other'),8,60))
        self.assertNotIn('fixture',str(store.data));store.failed=True
        with self.assertRaises(infra.RateBackendUnavailable):a.allow('writes',20,60)
    def test_cache_bounds_stale(self):
        with patch.multiple(s,CACHE={},CACHE_MAX_ENTRIES=3,CACHE_MAX_ITEM_BYTES=64):
            for i in range(6):self.assertEqual(s.cached(i,lambda i=i:{'value':i}),{'value':i})
            self.assertEqual(list(s.CACHE),[3,4,5]);self.assertEqual(s.cached(10,lambda:{'x':'x'*100}),{'x':'x'*100});self.assertNotIn(10,s.CACHE)
            def fail():raise OSError('synthetic')
            self.assertEqual(s.cached(5,fail,ttl=0),{'value':5,'stale':True})
    def test_upstream_size_limit_and_slot_release(self):
        import io
        with patch.object(s,'UPSTREAM_SLOTS',threading.BoundedSemaphore(1)):
            with patch.object(s.urllib.request,'urlopen',return_value=io.BytesIO(b'x'*5_000_001)):
                with self.assertRaises(ValueError):s.request('https://example.test')
            with patch.object(s.urllib.request,'urlopen',side_effect=OSError('synthetic')):
                with self.assertRaises(OSError):s.request('https://example.test')
            with patch.object(s.urllib.request,'urlopen',return_value=io.BytesIO(b'ok')):
                self.assertEqual(s.request('https://example.test'),b'ok')
    def test_live_redis(self):
        url=os.getenv('MACROSCOPE_TEST_REDIS_URL')
        if not url:self.skipTest('Real Redis fixture only in CI')
        env={'MACROSCOPE_RATE_BACKEND':'redis','MACROSCOPE_REDIS_URL':url,'MACROSCOPE_RATE_NAMESPACE':'ms-test:'+secrets.token_hex(8)}
        a=infra.configure_limits(s.sec.Limits(),env);b=infra.configure_limits(s.sec.Limits(),env)
        self.assertTrue(a.allow('shared',2,2));self.assertTrue(b.allow('shared',2,2));self.assertFalse(a.allow('shared',2,2));time.sleep(2.1);self.assertTrue(b.allow('shared',2,2))
        with ThreadPoolExecutor(max_workers=8) as ex:
            accepted=list(ex.map(lambda i:(a if i%2 else b).allow('parallel',8,10),range(64)))
        self.assertEqual(sum(accepted),8)
    def test_limit_service_failure_http(self):
        # Verify transport-independent fail-closed behavior; no database writes.
        class Broken:
            def allow(self,*args):raise infra.RateBackendUnavailable('unavailable')
        with patch.object(s,'LIMITS',Broken()):
            status,headers,raw=infra.capture(s.Handler,'POST','/api/action',self.headers(),b'{"action":"signup"}')
        self.assertEqual(status,503);self.assertNotIn(b'unavailable exception',raw)
    @staticmethod
    def headers():
        from email.message import Message
        h=Message();h['Content-Type']='application/json';h['Content-Length']=str(len(b'{"action":"signup"}'));return h

class ASGIValidationTests(unittest.IsolatedAsyncioTestCase):
    async def call(self,app,method='GET',path=b'/healthz',headers=(),body=b'',receiver=None):
        events=[]
        async def receive():return {'type':'http.request','body':body,'more_body':False}
        async def send(event):events.append(event)
        await app({'type':'http','method':method,'raw_path':path,'path':path.decode('ascii'),'query_string':b'','headers':list(headers)},receiver or receive,send)
        return events[0]['status'] if events else None
    async def test_reject_ambiguous_and_oversized_inputs(self):
        app=infra.ASGI(s.Handler)
        for kwargs,status in [({'method':'HEAD'},405),({'path':b'//host/path'},400),({'path':b'/'+b'a'*8192},414),({'headers':[(b'cookie',b'a'),(b'cookie',b'b')]},400),({'headers':[(b'authorization',b'a'),(b'authorization',b'b')]},400),({'headers':[(b'x-large',b'x'*16384)]},431),({'method':'POST','headers':[(b'content-length',b'65537')]},413),({'method':'POST','headers':[(b'content-length',b'1')],'body':b'xx'},400),({'method':'POST','headers':[(b'transfer-encoding',b'chunked')]},400)]:
            with self.subTest(kwargs=str(kwargs)[:100]):self.assertEqual(await self.call(app,**kwargs),status)
    async def test_slow_body_timeout(self):
        app=infra.ASGI(s.Handler,workers=2,body_timeout=.02)
        async def slow():await asyncio.sleep(.1);return {'type':'http.request','body':b''}
        self.assertEqual(await self.call(app,receiver=slow),408);self.assertEqual(app.slots._value,2)
    async def test_overload_and_cancellation(self):
        app=infra.ASGI(s.Handler,workers=2);started=threading.Event();release=threading.Event();lock=threading.Lock();active=0
        def blocking(*args):
            nonlocal active
            with lock:
                active+=1
                if active==2:started.set()
            release.wait(3);return 200,[],b''
        with patch.object(infra,'capture',blocking):
            tasks=[asyncio.create_task(self.call(app)) for _ in range(2)]
            try:
                self.assertTrue(await asyncio.to_thread(started.wait,2))
                self.assertEqual(await self.call(app),503)
                tasks[0].cancel()
                with self.assertRaises(asyncio.CancelledError):await tasks[0]
                self.assertEqual(await self.call(app),503)
            finally:release.set();await asyncio.gather(*tasks,return_exceptions=True)
        for _ in range(100):
            if app.slots._value==2:break
            await asyncio.sleep(.01)
        self.assertEqual(app.slots._value,2)

class LoadTests(base.StagingTests):
    def test_bounded_read_burst(self):
        # A smoke workload against an ephemeral server, not capacity certification.
        routes=['/healthz','/','/api/research/catalog','/api/state','/api/community','/api/archive']*10
        started=time.perf_counter()
        def request(path):
            t=time.perf_counter();status,_,body=self.req(path);return status,time.perf_counter()-t,len(body)
        with ThreadPoolExecutor(max_workers=4) as ex:results=list(ex.map(request,routes))
        elapsed=time.perf_counter()-started
        self.assertTrue(all(status==200 and n>0 for status,_,n in results));times=sorted(t for _,t,_ in results)
        print(f'Loopback synthetic workload: {len(results)} responses; {elapsed:.3f}s; p95 {times[56]*1000:.1f}ms; {len(results)/elapsed:.1f} requests/s')
        self.assertLess(elapsed,20)

if __name__=='__main__':unittest.main()
