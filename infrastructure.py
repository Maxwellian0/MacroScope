"""Beta.4 review: bounded ASGI transport and optional shared Redis quotas.
No production approval. The existing Handler owns the application routes.
"""
import asyncio
import hashlib
import io
import json
import logging
import re
from email.message import Message
from urllib.parse import urlsplit

LOG = logging.getLogger(__name__)
MAX_BODY = 65536
MAX_TARGET = 8192
MAX_HEADER = 16384


class RateBackendUnavailable(RuntimeError):
    pass


# An atomic operation, using Redis's own expiry clock. Denied requests don't
# extend the window. No key with missing expiry is silently accepted.
LUA = """
local value = redis.call('GET', KEYS[1])
if not value then
    redis.call('SET', KEYS[1], '1', 'EX', ARGV[2])
    return 1
end
if redis.call('TTL', KEYS[1]) < 0 then return -1 end
if tonumber(value) >= tonumber(ARGV[1]) then return 0 end
redis.call('INCR', KEYS[1])
return 1
"""


class RedisLimits:
    def __init__(self, client, namespace='macroscope:staging'):
        if not re.fullmatch(r'[a-zA-Z0-9:_-]{1,80}', namespace):
            raise ValueError('Invalid rate-limit namespace')
        self.client = client
        self.namespace = namespace

    def allow(self, key, limit, seconds):
        # Avoid storing raw usernames in Redis; hashes are pseudonymous data.
        token = hashlib.sha256(json.dumps(key, separators=(',', ':')).encode()).hexdigest()
        redis_key = f'{self.namespace}:quota:{token}'
        try:
            result = self.client.eval(LUA, 1, redis_key, int(limit), int(seconds))
            if result not in (0, 1):
                raise RuntimeError('Counter state invalid')
            return result == 1
        except Exception:
            # Never fall back to independent process counters on failure.
            raise RateBackendUnavailable('Rate-limit backend unavailable') from None


def configure_limits(local, env):
    backend = env.get('MACROSCOPE_RATE_BACKEND', 'local')
    url = env.get('MACROSCOPE_REDIS_URL', '')
    if backend == 'local':
        if url:
            raise ValueError('Redis URL configured without Redis rate backend')
        return local
    if backend != 'redis' or not url:
        raise ValueError('Configure a Redis rate backend and URL together')
    try:
        u = urlsplit(url)
        host = u.hostname or ''
        if u.scheme not in ('redis', 'rediss') or not host or u.query or u.fragment or u.path not in ('', '/', '/0'):
            raise ValueError()
        if u.scheme == 'redis' and host not in ('localhost', '127.0.0.1', '::1') and not host.endswith('.railway.internal'):
            raise ValueError()
        if host not in ('localhost', '127.0.0.1', '::1') and not u.password:
            raise ValueError()
    except ValueError:
        raise ValueError('Use a private authenticated Redis URL or TLS Redis URL; no URL options') from None
    try:
        import redis
        from redis.retry import Retry
        from redis.backoff import NoBackoff
        kwargs = dict(socket_connect_timeout=1, socket_timeout=1, max_connections=16,
                      retry=Retry(NoBackoff(), 0), protocol=2)
        if u.scheme == 'rediss':
            kwargs.update(ssl_cert_reqs='required', ssl_check_hostname=True)
        client = redis.Redis.from_url(url, **kwargs)
        if not client.ping():
            raise RuntimeError()
        result = RedisLimits(client, env.get('MACROSCOPE_RATE_NAMESPACE', 'macroscope:staging'))
        # Test scripting permission and expiry atomically without user keys.
        import secrets
        if not result.allow(('startup', secrets.token_hex(16)), 1, 10):
            raise RuntimeError()
        return result
    except Exception:
        raise ValueError('Redis configuration or connectivity check failed') from None


def worker_count(env):
    raw = env.get('MACROSCOPE_REQUEST_WORKERS', '8')
    if not re.fullmatch(r'[0-9]{1,2}', raw) or not 2 <= int(raw) <= 16:
        raise ValueError('MACROSCOPE_REQUEST_WORKERS must be 2–16')
    return int(raw)


def capture(handler_type, method, target, headers, body):
    # No HTTP framing or socket parsing in the adapter. Uvicorn owns that.
    class Captured(handler_type):
        def __init__(self):
            self.command = method
            self.request_version = "HTTP/1.1"
            self._headers_buffer = []
            self.path = target
            self.headers = headers
            self.rfile = io.BytesIO(body)
            self.wfile = io.BytesIO()
            self.response_headers = []
            self.status = 500
        def send_response(self, code, message=None):
            self.status = code
            self.response_headers = [(b'server', b'MacroScope')]
            self.wfile = io.BytesIO()
        def send_header(self, keyword, value):
            self.response_headers.append((keyword.lower().encode('ascii'), value.encode('latin-1')))
        def flush_headers(self):
            pass
    request = Captured()
    if method == 'GET':
        request.do_GET()
    else:
        request.do_POST()
    return request.status, request.response_headers, request.wfile.getvalue()


class ASGI:
    """HTTP-only compatibility adapter, with bounded bodies and in-flight work."""
    def __init__(self, handler_type, workers=8, body_timeout=10):
        self.handler_type = handler_type
        self.slots = asyncio.Semaphore(workers)
        self.body_timeout = body_timeout

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            raise RuntimeError('Only HTTP is enabled')

        async def reply(status, payload, extra=()):
            raw = json.dumps({'error': payload}).encode()
            h = [(b'content-type', b'application/json'), (b'cache-control', b'no-store'),
                 (b'content-length', str(len(raw)).encode()), (b'x-content-type-options', b'nosniff'),
                 (b'x-robots-tag', b'noindex, nofollow'), (b'x-frame-options', b'DENY')]
            await send({'type': 'http.response.start', 'status': status, 'headers': h+list(extra)})
            await send({'type': 'http.response.body', 'body': raw})

        method = scope['method']
        if method not in ('GET', 'POST'):
            return await reply(405, 'Method not allowed', [(b'allow', b'GET, POST')])
        try:
            raw_path = scope.get('raw_path') or scope['path'].encode('ascii')
            query = scope.get('query_string', b'')
            if len(raw_path)+len(query)>MAX_TARGET:
                return await reply(414, 'Request target too long')
            target = raw_path.decode('ascii') + ('?'+query.decode('ascii') if query else '')
            if not raw_path.startswith(b'/') or raw_path.startswith(b'//') or b'?' in raw_path or b'#' in raw_path or any(x<32 or x==127 for x in raw_path+query):
                return await reply(400, 'Invalid request target')
            headers = Message()
            seen = set(); total = 0
            for key, val in scope['headers']:
                total += len(key)+len(val)+4
                if total>MAX_HEADER:
                    return await reply(431, 'Request headers too large')
                k = key.decode('ascii').lower()
                if k in seen and k in ('authorization','cookie','content-length','content-type','origin','host','transfer-encoding'):
                    return await reply(400, 'Duplicate request header')
                seen.add(k)
                if b'\r' in val or b'\n' in val:
                    return await reply(400, 'Invalid request header')
                headers[k] = val.decode('latin-1')
            if 'transfer-encoding' in seen:
                return await reply(400, 'Transfer encoding not supported')
            length = headers.get('content-length', '0')
            if not re.fullmatch(r'[0-9]{1,12}', length):
                return await reply(400, 'Invalid request length')
            length = int(length)
            if length>MAX_BODY:
                return await reply(413, 'Request too large')
            if method=='GET' and length:
                return await reply(400, 'GET request body not supported')
        except (ValueError, UnicodeError):
            return await reply(400, 'Invalid request')
        if self.slots.locked():
            return await reply(503, 'Server busy; retry later', [(b'retry-after',b'2')])
        await self.slots.acquire()
        handed_off = False
        try:
            body = bytearray()
            try:
                async with asyncio.timeout(self.body_timeout):
                    while True:
                        event = await receive()
                        if event['type']=='http.disconnect':
                            return
                        if event['type']!='http.request':
                            return await reply(400, 'Invalid request body')
                        chunk = event.get('body',b'')
                        if len(body)+len(chunk)>MAX_BODY:
                            return await reply(413, 'Request too large')
                        if len(body)+len(chunk)>length:
                            return await reply(400, 'Request length mismatch')
                        body.extend(chunk)
                        if not event.get('more_body',False):
                            break
            except TimeoutError:
                return await reply(408, 'Request body timeout')
            if len(body)!=length:
                return await reply(400, 'Request length mismatch')
            future = asyncio.get_running_loop().run_in_executor(None, capture, self.handler_type, method, target, headers, bytes(body))
            handed_off=True
            def release(done):
                self.slots.release()
                # Retrieve exceptions even if the client cancelled its request.
                if not done.cancelled():
                    done.exception()
            future.add_done_callback(release)
            try:
                status, response_headers, raw = await asyncio.shield(future)
            except Exception:
                LOG.error('Application request failed')
                return await reply(500, 'Unexpected server error')
            await send({'type':'http.response.start','status':status,'headers':response_headers})
            await send({'type':'http.response.body','body':raw})
        finally:
            if not handed_off:
                self.slots.release()


def serve(handler_type, host, port, workers):
    import uvicorn
    # Single worker deliberately: one SQLite writer domain and one collector.
    uvicorn.run(ASGI(handler_type,workers), host=host, port=port, workers=1,
                loop='asyncio', http='h11', ws='none', lifespan='off', proxy_headers=False,
                access_log=False, server_header=False, limit_concurrency=workers*4,
                backlog=64, timeout_keep_alive=5, timeout_graceful_shutdown=30,
                h11_max_incomplete_event_size=MAX_HEADER)
