"""Runs inside the agent's container: local programs using the service sockets."""
import hashlib, os, socket, sys, threading, time

D = '/run/envara-test'

def conn(service):
    s = socket.socket(socket.AF_UNIX); s.connect(f'{D}/{service}.sock'); return s

def echo(data):
    s = conn('echo'); out = []
    def reader():
        while (b := s.recv(1 << 20)): out.append(b)
    t = threading.Thread(target=reader); t.start()
    s.sendall(data); s.shutdown(socket.SHUT_WR); t.join(30); s.close()
    return b''.join(out)

def check(name, ok, detail=''):
    print(('PASS ' if ok else 'FAIL ') + name + (f' ({detail})' if detail else ''), flush=True)

data = os.urandom(5 * 1024 * 1024 + 3)
t0 = time.time(); back = echo(data)
check('5 MiB echo intact', hashlib.sha256(back).digest() == hashlib.sha256(data).digest(), f'{len(data) / (time.time() - t0) / 1e6:.0f} MB/s round trip')

slow = conn('slow'); slow.setblocking(False); stuffed = 0
try:
    while stuffed < 8 * 1024 * 1024: stuffed += slow.send(os.urandom(65536))
except BlockingIOError: pass
t0 = time.time(); r = echo(b'ping'); dt = time.time() - t0
check('echo answers while another stream is stuck', r == b'ping', f'{dt * 1000:.0f} ms; {stuffed} bytes accepted before the stuck stream pushed back')

results = [None] * 20
def worker(i):
    d = os.urandom(256 * 1024); results[i] = echo(d) == d
ts = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
[t.start() for t in ts]; [t.join(60) for t in ts]
check('20 parallel streams', all(results), f'{sum(bool(x) for x in results)}/20')

s = conn('nope'); s.settimeout(5)
try: got = s.recv(1); check('unknown service is closed by the host', got == b'')
except OSError as e: check('unknown service is closed by the host', True, type(e).__name__)
slow.close()
print('sockets:', sorted(os.listdir(D)), 'mode', oct(os.stat(f'{D}/echo.sock').st_mode & 0o777), flush=True)
