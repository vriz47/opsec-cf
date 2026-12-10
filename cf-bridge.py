#!/usr/bin/env python3
import hmac, json, os, re, sys, urllib.request, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

KEY = os.environ.get('BRIDGE_KEY', '').strip()
PROXY = 'http://127.0.0.1:9052'
ALLOW = re.compile(r'(^|\.)(lk21official\.cc|videonode\.de|gudangvape\.com|playcdn\.de)$', re.I)
UA = 'Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36'
opener = urllib.request.build_opener(urllib.request.ProxyHandler({'http': PROXY, 'https': PROXY}))

class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, fmt, *args):
        print('%s - %s' % (self.address_string(), fmt % args), flush=True)

    def _send(self, code, body=b'', ctype='application/octet-stream', final=''):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Final-URL', final)
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == '/health':
            return self._send(200, b'{"ok":true}', 'application/json')
        self._send(404, b'{"error":"not found"}', 'application/json')

    def do_POST(self):
        if self.path != '/fetch':
            return self._send(404, b'{"error":"not found"}', 'application/json')
        if not hmac.compare_digest(self.headers.get('X-Bridge-Key', ''), KEY):
            return self._send(401, b'{"error":"unauthorized"}', 'application/json')
        try:
            n = int(self.headers.get('Content-Length', '0') or 0)
            req = json.loads(self.rfile.read(n) or b'{}')
            url = req.get('url') or ''
            method = (req.get('method') or 'GET').upper()
            headers = req.get('headers') or {}
            body = req.get('body')
            u = urllib.parse.urlsplit(url)
            if u.scheme not in ('http', 'https') or not u.hostname or not ALLOW.search(u.hostname):
                return self._send(403, b'{"error":"host not allowed"}', 'application/json')
            h = {'User-Agent': UA, 'Accept': 'text/html,application/xhtml+xml,application/json,*/*'}
            for k, v in headers.items():
                if k.lower() in ('user-agent', 'accept', 'accept-language', 'referer', 'origin', 'content-type', 'x-requested-with'):
                    h[k] = str(v)
            data = None
            if body is not None:
                data = body.encode('utf-8', 'replace') if isinstance(body, str) else bytes(body)
            r = urllib.request.Request(url, data=data, method=method, headers=h)
            with opener.open(r, timeout=35) as resp:
                raw = resp.read(16 * 1024 * 1024)
                ctype = resp.headers.get('Content-Type', 'application/octet-stream')
                final = resp.geturl()
                return self._send(resp.status, raw, ctype, final)
        except urllib.error.HTTPError as e:
            raw = e.read(1024 * 1024)
            ctype = e.headers.get('Content-Type', 'text/plain')
            return self._send(e.code, raw, ctype, e.geturl() or url)
        except Exception as e:
            return self._send(502, json.dumps({'error': str(e)}).encode(), 'application/json')

if __name__ == '__main__':
    port = int(os.environ.get('PORT', '8080'))
    ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
