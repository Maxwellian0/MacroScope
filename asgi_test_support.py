"""Disposable loopback ASGI test server, matching existing test harness API."""
import socket
import threading
import time
import uvicorn
from infrastructure import ASGI

class TestServer:
    def __init__(self,address,handler,workers=8):
        if address != ('127.0.0.1',0):raise ValueError('Test server must be loopback and ephemeral')
        self.socket=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self.socket.bind(address)
        self.server_port=self.socket.getsockname()[1]
        self.server=uvicorn.Server(uvicorn.Config(ASGI(handler,workers),http='h11',ws='none',lifespan='off',
            log_level='error',access_log=False,proxy_headers=False,server_header=False,
            limit_concurrency=workers*4,timeout_keep_alive=2,timeout_graceful_shutdown=5))
        self.stopped=threading.Event()
    def serve_forever(self):
        try:self.server.run(sockets=[self.socket])
        finally:self.stopped.set()
    def ready(self):
        deadline=time.monotonic()+5
        while not self.server.started:
            if self.stopped.is_set() or time.monotonic()>deadline:raise RuntimeError('ASGI test server failed to start')
            time.sleep(.01)
    def shutdown(self):
        self.server.should_exit=True
        if not self.stopped.wait(10):raise RuntimeError('ASGI test server failed to stop')
    def server_close(self):self.socket.close()
