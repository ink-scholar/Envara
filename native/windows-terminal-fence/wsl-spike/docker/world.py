"""Stand-ins for the outside world and for two different routes.

world  : HTTP server in the "world" namespace; answers with the client address
         (which route the request left through) and logs it.
route  : CONNECT proxy on a Unix socket (what the host side of the channel
         would be); connects out from a fixed source address.
"""
import http.server, os, socket, sys, threading

def world(addr, log):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = f'client={self.client_address[0]} path={self.path}\n'.encode()
            with open(log, 'a') as f: f.write(body.decode())
            self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    http.server.ThreadingHTTPServer((addr, 80), H).serve_forever()

HOSTS = {'site.test': '10.9.0.100', 'other.test': '10.9.0.100'}

def pipe(a, b):
    try:
        while (d := a.recv(65536)): b.sendall(d)
    except OSError: pass
    finally:
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass

def route(sock_path, src):
    if os.path.exists(sock_path): os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX); srv.bind(sock_path); os.chmod(sock_path, 0o600); srv.listen(64)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=serve, args=(c, src), daemon=True).start()

def serve(c, src):
    buf = b''
    while b'\r\n\r\n' not in buf:
        d = c.recv(4096)
        if not d: return c.close()
        buf += d
    head, rest = buf.split(b'\r\n\r\n', 1)
    method, target = head.split(b' ')[:2]
    if method != b'CONNECT':
        c.sendall(b'HTTP/1.1 405 CONNECT only\r\n\r\n'); return c.close()
    host, port = target.decode().rsplit(':', 1)
    try:
        u = socket.create_connection((HOSTS.get(host, host), int(port)), timeout=5, source_address=(src, 0))
    except OSError:
        c.sendall(b'HTTP/1.1 502 Bad Gateway\r\n\r\n'); return c.close()
    c.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
    if rest: u.sendall(rest)
    threading.Thread(target=pipe, args=(u, c), daemon=True).start()
    pipe(c, u)

if __name__ == '__main__':
    if sys.argv[1] == 'world': world(sys.argv[2], sys.argv[3])
    else: route(sys.argv[2], sys.argv[3])
