// Loopback-only fixtures: the host and agent ends run in this process, joined
// by in-memory pipes, and every "service" is a local TCP server bound to port 0.
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import crypto from 'node:crypto';
import { PassThrough } from 'node:stream';
import { once } from 'node:events';
import { CHANNEL_VERSION, FRAME, HEADER_BYTES, INITIAL_WINDOW, MAX_PAYLOAD, createFrameDecoder, createWslChannel, encodeFrame }
  from '../electron/wsl-channel.mjs';

const listen = async (t, onSocket) => {
  const server = net.createServer({ allowHalfOpen: true }, onSocket);
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => server.close());
  return server.address().port;
};
const connectTo = port => async () => { const s = net.connect({ port, host: '127.0.0.1', allowHalfOpen: true }); await once(s, 'connect'); return s; };
// Clients are half-open capable, so a peer's FIN shows up as 'end', not 'close'.
const gone = socket => Promise.race([once(socket, 'end'), once(socket, 'close')]);
const readAll = socket => new Promise((resolve, reject) => {
  const parts = []; socket.on('data', d => parts.push(d)); socket.on('end', () => resolve(Buffer.concat(parts))); socket.on('error', reject);
});

/** host <-> agent over two in-memory pipes; `client()` is a local program
 *  connecting to the agent's listener for `service` (the distro-side socket). */
async function pair(t, services, options = {}) {
  const a2h = new PassThrough(options.pipe), h2a = new PassThrough(options.pipe);
  const closes = { host: [], agent: [] };
  const host = createWslChannel({ role: 'host', input: a2h, output: h2a, services, onClose: e => closes.host.push(e), ...options.host });
  const agent = createWslChannel({ role: 'agent', input: h2a, output: a2h, onClose: e => closes.agent.push(e), ...options.agent });
  const listeners = new Map();
  const client = async service => {
    if (!listeners.has(service)) listeners.set(service, await listen(t, socket => agent.open(service, socket)));
    const s = net.connect({ port: listeners.get(service), host: '127.0.0.1', allowHalfOpen: true });
    await once(s, 'connect'); return s;
  };
  t.after(() => { host.close(); agent.close(); });
  return { host, agent, client, closes, a2h, h2a };
}

test('frames round-trip through arbitrary chunking and refuse impossible frames', () => {
  const payload = crypto.randomBytes(5000);
  const wire = Buffer.concat([encodeFrame(FRAME.HELLO, 0, Buffer.from(CHANNEL_VERSION)), encodeFrame(FRAME.DATA, 7, payload), encodeFrame(FRAME.FIN, 7)]);
  const decoder = createFrameDecoder(), frames = [];
  for (let i = 0; i < wire.length; i++) frames.push(...decoder.push(wire.subarray(i, i + 1)));
  assert.deepEqual(frames.map(f => [f.type, f.stream, f.payload.length]), [[FRAME.HELLO, 0, CHANNEL_VERSION.length], [FRAME.DATA, 7, 5000], [FRAME.FIN, 7, 0]]);
  assert.ok(frames[1].payload.equals(payload));
  assert.equal(decoder.buffered(), 0);
  const bad = Buffer.alloc(HEADER_BYTES); bad[0] = 99;
  assert.throws(() => createFrameDecoder().push(bad), { reason: 'frame-type' });
  const big = Buffer.alloc(HEADER_BYTES); big[0] = FRAME.DATA; big.writeUInt32BE(MAX_PAYLOAD + 1, 5);
  assert.throws(() => createFrameDecoder().push(big), { reason: 'frame-too-large' });
  assert.throws(() => encodeFrame(FRAME.DATA, 1, Buffer.alloc(MAX_PAYLOAD + 1)), { code: 'WSL_CHANNEL_INVALID' });
});

test('a stream carries several megabytes both ways intact', async t => {
  const port = await listen(t, socket => socket.pipe(socket));
  const { client } = await pair(t, { echo: connectTo(port) });
  const data = crypto.randomBytes(3 * 1024 * 1024 + 17);
  const socket = await client('echo');
  const received = readAll(socket);
  socket.end(data);
  assert.ok((await received).equals(data));
});

test('a destination that stops reading does not stall the other streams', async t => {
  const stuck = [];
  const slowPort = await listen(t, socket => { socket.pause(); stuck.push(socket); });
  const echoPort = await listen(t, socket => socket.pipe(socket));
  let toSlow = null;
  const { client, host } = await pair(t, { slow: async () => (toSlow = await connectTo(slowPort)()), echo: connectTo(echoPort) });
  const slow = await client('slow');
  slow.write(crypto.randomBytes(8 * 1024 * 1024));
  await new Promise(r => setTimeout(r, 200));
  const started = Date.now();
  const fast = await client('echo');
  const reply = readAll(fast);
  fast.end('ping');
  assert.equal((await reply).toString(), 'ping');
  assert.ok(Date.now() - started < 2000, 'the echo stream answered while the slow one was full');
  assert.equal(host.snapshot().closed, false);
  // Without per-stream credit the host would hold all 8 MiB for the stuck
  // destination; with it, at most one window is in flight towards it.
  assert.ok(toSlow.writableLength <= INITIAL_WINDOW, `host buffers ${toSlow.writableLength} bytes for the stuck stream`);
  slow.destroy(); for (const s of stuck) s.destroy();
});

test('half-close carries FIN each way so request/response protocols finish', async t => {
  const port = await listen(t, socket => {
    let n = 0; socket.on('data', d => { n += d.length; }); socket.on('end', () => socket.end(`got ${n}`));
  });
  const { client } = await pair(t, { count: connectTo(port) });
  const socket = await client('count');
  const reply = readAll(socket);
  socket.end(Buffer.alloc(300000, 1));
  assert.equal((await reply).toString(), 'got 300000');
});

test('the host decides: unknown or unavailable services are rejected without closing the channel', async t => {
  const { client, host, agent } = await pair(t, { down: async () => { throw new Error('route unavailable'); }, none: async () => null });
  for (const service of ['nope', 'down', 'none']) {
    const socket = await client(service);
    socket.on('error', () => {}); socket.resume();
    await gone(socket);
  }
  assert.equal(host.snapshot().closed, false);
  assert.equal(agent.snapshot().streams, 0);
  assert.equal(host.snapshot().streams, 0);
});

test('a destination reset aborts only its stream', async t => {
  const port = await listen(t, socket => socket.once('data', () => socket.resetAndDestroy()));
  const echoPort = await listen(t, socket => socket.pipe(socket));
  const { client, host } = await pair(t, { reset: connectTo(port), echo: connectTo(echoPort) });
  const socket = await client('reset');
  socket.on('error', () => {}); socket.resume();
  socket.write('x');
  await gone(socket);
  const fast = await client('echo'); const reply = readAll(fast); fast.end('still here');
  assert.equal((await reply).toString(), 'still here');
  assert.equal(host.snapshot().streams, 0);
});

test('the agent going away ends the channel and every stream (no route remains)', async t => {
  const port = await listen(t, socket => socket.pipe(socket));
  const { client, a2h, closes } = await pair(t, { echo: connectTo(port) });
  const socket = await client('echo');
  socket.on('error', () => {}); socket.resume();
  socket.write('hello');
  await new Promise(r => setTimeout(r, 50));
  a2h.end();
  await gone(socket);
  assert.deepEqual(closes.host, [null]);
});

test('streams beyond the limit are refused as busy', async t => {
  const held = [];
  const port = await listen(t, socket => held.push(socket));
  const { client, host } = await pair(t, { hold: connectTo(port) }, { host: { maxStreams: 2 } });
  const a = await client('hold'), b = await client('hold');
  await new Promise(r => setTimeout(r, 50));
  const c = await client('hold'); c.on('error', () => {}); c.resume();
  await gone(c);
  assert.equal(host.snapshot().streams, 2);
  a.destroy(); b.destroy(); for (const s of held) s.destroy();
});

/** Raw peer: frames are written straight into the host's input. */
function rawHost(t, services = {}) {
  const input = new PassThrough(), output = new PassThrough(), closes = [], frames = [];
  const decoder = createFrameDecoder();
  output.on('data', d => frames.push(...decoder.push(d)));
  const host = createWslChannel({ role: 'host', input, output, services, onClose: e => closes.push(e) });
  t.after(() => host.close());
  const write = (...list) => { for (const f of list) input.write(encodeFrame(...f)); };
  return { host, write, closes, frames };
}
const hello = [FRAME.HELLO, 0, Buffer.from(CHANNEL_VERSION)];
const settle = () => new Promise(r => setTimeout(r, 30));

test('the first frame must be the matching HELLO', async t => {
  for (const first of [[FRAME.HELLO, 0, Buffer.from('envara-wsl-channel/2')], [FRAME.OPEN, 1, Buffer.from('echo')]]) {
    const { write, closes, frames } = rawHost(t);
    write(first); await settle();
    assert.equal(closes[0]?.reason, 'hello-invalid');
    assert.equal(frames.length, 0, 'nothing is answered before a valid HELLO');
  }
  const { write, frames } = rawHost(t);
  write(hello); await settle();
  assert.equal(frames[0].type, FRAME.HELLO);
});

test('out-of-contract frames end the whole channel', async t => {
  const port = await listen(t, socket => socket.resume());
  const cases = [
    { name: 'even stream id from the agent', frames: [[FRAME.OPEN, 2, Buffer.from('echo')]], reason: 'open-invalid' },
    { name: 'bad service name', frames: [[FRAME.OPEN, 1, Buffer.from('../etc')]], reason: 'service-invalid' },
    { name: 'data before accept', frames: [[FRAME.OPEN, 1, Buffer.from('slow-connect')], [FRAME.DATA, 1, Buffer.from('x')]], reason: 'data-invalid' },
    { name: 'data beyond the granted window', accepted: true,
      frames: Array.from({ length: INITIAL_WINDOW / MAX_PAYLOAD + 1 }, () => [FRAME.DATA, 1, Buffer.alloc(MAX_PAYLOAD)]), reason: 'credit-exceeded' },
    { name: 'zero credit', accepted: true, frames: [[FRAME.CREDIT, 1, Buffer.alloc(4)]], reason: 'credit-invalid' },
    { name: 'credit overflow', accepted: true, frames: [[FRAME.CREDIT, 1, Buffer.from([0xff, 0xff, 0xff, 0xff])]], reason: 'credit-invalid' },
    { name: 'second HELLO', frames: [hello], reason: 'frame-unexpected' },
  ];
  for (const c of cases) {
    const services = { echo: connectTo(port), 'slow-connect': () => new Promise(() => {}) };
    const { write, closes } = rawHost(t, services);
    write(hello);
    if (c.accepted) { write([FRAME.OPEN, 1, Buffer.from('echo')]); await settle(); }
    write(...c.frames); await settle();
    assert.equal(closes[0]?.reason, c.reason, c.name);
  }
});

test('data for a stream that was already reset is dropped, not fatal', async t => {
  const port = await listen(t, socket => socket.resetAndDestroy());
  const { write, closes, frames, host } = rawHost(t, { gone: connectTo(port) });
  write(hello, [FRAME.OPEN, 1, Buffer.from('gone')]);
  // The reset can land before or after the connection completes: RESET or REJECT.
  for (let i = 0; i < 200 && !frames.some(f => (f.type === FRAME.RESET || f.type === FRAME.REJECT) && f.stream === 1); i++) await settle();
  assert.ok(frames.some(f => (f.type === FRAME.RESET || f.type === FRAME.REJECT) && f.stream === 1));
  write([FRAME.DATA, 1, Buffer.from('late')], [FRAME.CREDIT, 1, Buffer.from([0, 0, 0, 1])], [FRAME.FIN, 1]); await settle();
  assert.deepEqual(closes, []);
  assert.equal(host.snapshot().streams, 0);
});
