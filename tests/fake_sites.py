# -*- coding: utf-8 -*-
"""False-positive trap matrix for ihoneyBakFileScan.

MODE:
  clean           -> real hits + 404 for the rest (true-positive baseline)
  catchall_bin    -> 200 application/octet-stream + 1KB random bytes for ANY path
  catchall_text   -> 200 text/plain + Chinese WAF notice for ANY path
  gzip_waf        -> 200 application/octet-stream + gzip-compressed HTML challenge
  spa             -> 200 text/html SPA shell for ANY path (soft 404)
  tiny_head       -> HEAD: 200 octet-stream len=2 ; GET: 404
  mislabel_zip    -> real zip bytes served as text/html (strict should reject)
"""
import gzip
import os
import random
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

MODE = os.environ.get('MODE', 'clean')
LATENCY = float(os.environ.get('FAKE_LATENCY', '0.01'))

GZ = b'\x1f\x8b\x08\x00' + os.urandom(60)
HITS = {
    '/www.zip': ('application/zip', b'PK\x03\x04' + b'A' * 8192),
    '/backup.sql': ('text/plain; charset=utf-8',
                    b'-- MySQL dump\nCREATE TABLE t (id int);\n' + b'INSERT INTO t VALUES (1);\n' * 200),
    '/db.tar.gz': ('application/octet-stream', GZ + b'B' * 4000),
    '/data.sqlite': ('application/octet-stream', b'SQLite format 3\x00' + b'C' * 4000),
    '/wp.7z': ('application/x-7z-compressed', b"7z\xbc\xaf'\x1c" + b'D' * 4000),
    '/old.bak': ('application/octet-stream', b'\x00\x01\x02' + b'E' * 3000),
    '/site.tar': ('application/octet-stream',
                  b'./file.txt' + b'\x00' * (257 - len('./file.txt')) + b'ustar\x0000'
                  + b'F' * 2000),
}
WAF_HTML = ('<!DOCTYPE html><html><head><title>\u62d2\u7edd\u8bbf\u95ee</title></head>'
            '<body><h1>\u60a8\u7684\u8bf7\u6c42\u88ab\u62e6\u622a\uff0c\u8bf7\u8054\u7cfb\u7ba1\u7406\u5458</h1>'
            '</body></html>').encode()
SPA = b'<!DOCTYPE html><html><head><script src="/app.js"></script></head><body><div id="app"></div></body></html>'
RANDOM_BLOB = os.urandom(1024)
NOT_FOUND = (b'<!DOCTYPE html><html><head><title>404 Not Found</title></head>'
             b'<body><h1>Not Found</h1><p>The requested URL was not found.</p></body></html>')


class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    disable_nagle_algorithm = True
    server_version = 'nginx/1.24.0'

    def log_message(self, fmt, *args):  # noqa: A003
        pass

    def _send_chunked(self, code, ctype, body):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Transfer-Encoding', 'chunked')
        self.end_headers()
        for i in range(0, len(body), 256):
            chunk = body[i:i + 256]
            self.wfile.write(f'{len(chunk):x}\r\n'.encode() + chunk + b'\r\n')
        self.wfile.write(b'0\r\n\r\n')

    def _send_head_liar(self):
        self.send_response(200)
        self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Content-Length', '1048576')
        self.end_headers()

    def _send(self, code, ctype, body, body_ok=True, extra=None):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body_ok:
            self.wfile.write(body)

    def _handle(self, body_ok):
        if LATENCY:
            time.sleep(LATENCY)
        path = urlparse(self.path).path

        if MODE == 'catchall_bin':
            return self._send(200, 'application/octet-stream', RANDOM_BLOB, body_ok)
        if MODE == 'catchall_text':
            return self._send(200, 'text/plain; charset=utf-8', WAF_HTML, body_ok)
        if MODE == 'spa':
            return self._send(200, 'text/html; charset=utf-8', SPA, body_ok)
        if MODE == 'gzip_waf':
            blob = gzip.compress(WAF_HTML)
            return self._send(200, 'application/octet-stream', blob, body_ok,
                              extra={'Content-Encoding': 'gzip'})
        if MODE == 'tiny_head':
            if self.command == 'HEAD':
                return self._send(200, 'application/octet-stream', b'PK', body_ok=False)
            return self._send(404, 'text/html', NOT_FOUND, body_ok)

        if MODE == 'soft404_text':
            body = ('\u62b1\u6b49\uff0c\u9875\u9762\u4e0d\u5b58\u5728\uff1a' + path).encode()
            body += b' ' * (len(path) % 37)
            return self._send(200, 'text/plain; charset=utf-8', body, body_ok)
        if MODE == 'catchall_dynbin':
            blob = os.urandom(random.randint(500, 1500))
            return self._send(200, 'application/octet-stream', blob, body_ok)
        if MODE == 'head_liar':
            if self.command == 'HEAD':
                return self._send_head_liar()
            return self._send(404, 'text/html', NOT_FOUND, body_ok)
        if MODE == 'sql_mariadb':
            if path == '/db.sql':
                body = (b'/*M!999999\\\\- enable the sandbox mode */\n'
                        b'-- MariaDB dump 10.19  Distrib 10.11.6-MariaDB\n'
                        b'DROP TABLE IF EXISTS `users`;\nCREATE TABLE `users` (`id` int);\n'
                        + b'INSERT INTO `users` VALUES (1);\n' * 100)
                return self._send(200, 'text/plain; charset=utf-8', body, body_ok)
            return self._send(404, 'text/html', NOT_FOUND, body_ok)
        if MODE == 'chunked_zip':
            if path == '/www.zip':
                if not body_ok:
                    return self._send(200, 'application/zip', b'PK\x03\x04' + b'Z' * 3000, body_ok=False)
                return self._send_chunked(200, 'application/zip', b'PK\x03\x04' + b'Z' * 3000)
            return self._send(404, 'text/html', NOT_FOUND, body_ok)

        if path == '/':
            return self._send(200, 'text/html', b'<!DOCTYPE html><html><body>hi</body></html>', body_ok)
        if path in HITS:
            ctype, body = HITS[path]
            if MODE == 'mislabel_zip' and path.endswith('.zip'):
                ctype = 'text/html; charset=utf-8'
            return self._send(200, ctype, body, body_ok)
        return self._send(404, 'text/html; charset=utf-8', NOT_FOUND, body_ok)

    def do_GET(self):
        self._handle(True)

    def do_HEAD(self):
        self._handle(False)


def serve(port=0):
    srv = ThreadingHTTPServer(('127.0.0.1', port), H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


if __name__ == '__main__':
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    srv = serve(port)
    print(f'{MODE} on http://127.0.0.1:{srv.server_address[1]}/', flush=True)
    while True:
        time.sleep(3600)
