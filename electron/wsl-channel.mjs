// Multiplexed byte streams over one private stdio pipe, for the WSL2 terminal
// environment (docs/windows-terminal-fence.md §8). The host end runs in the
// Envara main process and owns a `wsl.exe` child's stdin/stdout; the agent end
// runs inside the distro (native/wsl-agent mirrors the agent role) and accepts
// local connections on fixed Unix sockets, one per service.
//
// Frame: type u8 | stream u32 BE | length u32 BE | payload (<= 64 KiB).
//   HELLO   both  payload "envara-wsl-channel/1"; first frame in each direction
//   OPEN    agent odd stream id, payload = service name; the host decides what
//                 that name may reach, the agent never names a destination
//   ACCEPT  host  stream may carry DATA in both directions
//   REJECT  host  payload = short reason; the stream is gone
//   DATA    both  at most the credit the peer has granted on that stream
//   CREDIT  both  u32 increment, sent once the bytes reached their destination
//   FIN     both  no more DATA from the sender on that stream
//   RESET   both  the stream is aborted
// Each stream starts with INITIAL_WINDOW credit in each direction, so one slow
// destination never stalls the others. Any malformed or out-of-contract frame
// ends the whole channel: every stream is destroyed and nothing reconnects.

export const CHANNEL_VERSION = 'envara-wsl-channel/1';
export const FRAME = Object.freeze({ HELLO: 1, OPEN: 2, ACCEPT: 3, REJECT: 4, DATA: 5, CREDIT: 6, FIN: 7, RESET: 8 });
export const HEADER_BYTES = 9;
export const MAX_PAYLOAD = 65536;
export const INITIAL_WINDOW = 262144;
const MAX_WINDOW = 16 * 1024 * 1024;
const CREDIT_BATCH = 16384;
const SERVICE = /^[a-z][a-z0-9-]{0,31}$/;
const REASON = /^[a-z][a-z0-9-]{0,31}$/;

const fail = (reason, code = 'WSL_CHANNEL_PROTOCOL') => Object.assign(new Error(`WSL channel closed: ${reason}`), { code, reason });

export function encodeFrame(type, stream, payload = Buffer.alloc(0)) {
  if (!Number.isInteger(type) || type < 1 || type > 8 || !Number.isInteger(stream) || stream < 0 || stream > 0xffffffff
    || !Buffer.isBuffer(payload) || payload.length > MAX_PAYLOAD) throw fail('frame-invalid', 'WSL_CHANNEL_INVALID');
  const header = Buffer.alloc(HEADER_BYTES);
  header[0] = type; header.writeUInt32BE(stream, 1); header.writeUInt32BE(payload.length, 5);
  return payload.length ? Buffer.concat([header, payload]) : header;
}

/** Incremental decoder. `push` returns complete frames or throws on a frame
 *  that can never be valid (unknown type, oversized payload). */
export function createFrameDecoder() {
  let chunks = [], size = 0;
  return {
    push(bytes) {
      if (bytes.length) { chunks.push(bytes); size += bytes.length; }
      const frames = [];
      while (size >= HEADER_BYTES) {
        const buffer = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, size);
        chunks = [buffer];
        const type = buffer[0], length = buffer.readUInt32BE(5);
        if (type < 1 || type > 8) throw fail('frame-type');
        if (length > MAX_PAYLOAD) throw fail('frame-too-large');
        if (size < HEADER_BYTES + length) break;
        frames.push({ type, stream: buffer.readUInt32BE(1), payload: buffer.subarray(HEADER_BYTES, HEADER_BYTES + length) });
        const rest = buffer.subarray(HEADER_BYTES + length);
        chunks = rest.length ? [rest] : []; size = rest.length;
      }
      return frames;
    },
    buffered: () => size,
  };
}

/**
 * @param role 'host' (accepts OPEN through `services`) or 'agent' (calls `open`).
 * @param services host only: { [name]: async ({ service, stream }) => Duplex }.
 *   A missing name, a throw or a falsy result rejects the stream.
 * @param onClose called once with `null` (input ended) or the failure.
 * @param onReady called once when the peer's HELLO has arrived.
 */
export function createWslChannel({ role, input, output, services = {}, onClose = () => {}, onReady = () => {}, maxStreams = 256 } = {}) {
  if ((role !== 'host' && role !== 'agent') || !input || !output || typeof output.write !== 'function'
    || !Number.isInteger(maxStreams) || maxStreams < 1 || maxStreams > 4096) throw fail('channel-invalid', 'WSL_CHANNEL_INVALID');
  const streams = new Map(), decoder = createFrameDecoder();
  let helloSent = false, helloReceived = false, closed = false, outputBlocked = false, nextStream = 1;

  const send = (type, stream, payload) => {
    if (closed) return;
    if (!output.write(encodeFrame(type, stream, payload)) && !outputBlocked) {
      outputBlocked = true;
      output.once('drain', () => { outputBlocked = false; for (const s of streams.values()) pump(s); });
    }
  };
  const credit = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };

  function close(error = null) {
    if (closed) return;
    closed = true;
    for (const s of streams.values()) s.socket?.destroy();
    streams.clear();
    input.off?.('data', onData);
    try { output.end?.(); } catch { /* already closed */ }
    try { onClose(error); } catch { /* a consumer fault cannot reopen the channel */ }
  }
  const protocol = reason => close(fail(reason));

  function remove(s) {
    if (streams.get(s.id) !== s) return;
    streams.delete(s.id);
  }
  function reset(s, notify = true) {
    if (streams.get(s.id) !== s) return;
    remove(s);
    if (notify) send(FRAME.RESET, s.id);
    s.socket?.destroy();
  }
  function finishIfDone(s) {
    if (s.localFin && s.remoteFin && s.queue.length === 0) remove(s);
  }

  // Outbound: socket -> DATA, bounded by the peer's credit and by the pipe.
  function pump(s) {
    if (closed || streams.get(s.id) !== s || !s.accepted) return;
    while (s.queue.length && s.sendCredit > 0 && !outputBlocked) {
      let chunk = s.queue[0];
      const n = Math.min(chunk.length, s.sendCredit, MAX_PAYLOAD);
      if (n < chunk.length) { s.queue[0] = chunk.subarray(n); chunk = chunk.subarray(0, n); } else s.queue.shift();
      s.queued -= n; s.sendCredit -= n;
      send(FRAME.DATA, s.id, chunk);
    }
    if (s.queue.length === 0 && s.endPending && !s.localFin) { s.localFin = true; send(FRAME.FIN, s.id); finishIfDone(s); }
    // The local side is fully gone: whatever the peer still sends has nowhere to go.
    if (s.localFin && s.socketClosed && !s.remoteFin) return reset(s);
    if (!s.socket || s.socketClosed) return;
    if (s.queued >= MAX_PAYLOAD || outputBlocked) s.socket.pause(); else s.socket.resume();
  }

  function attach(s, socket) {
    s.socket = socket;
    socket.on('data', bytes => {
      if (streams.get(s.id) !== s || s.localFin) return;
      s.queue.push(bytes); s.queued += bytes.length; pump(s);
    });
    socket.on('end', () => { s.endPending = true; pump(s); });
    socket.on('error', () => {});
    socket.on('close', () => {
      if (streams.get(s.id) !== s) return;
      // A clean end still owes the peer its queued bytes and FIN; anything
      // else (error, destroy) aborts the stream.
      if (!s.endPending) return reset(s);
      s.socketClosed = true; pump(s);
    });
    if (!s.accepted) socket.pause(); else pump(s);
  }

  function newStream(id, service) {
    return { id, service, socket: null, accepted: false, sendCredit: INITIAL_WINDOW, recvAvailable: INITIAL_WINDOW,
      unacked: 0, queue: [], queued: 0, endPending: false, socketClosed: false, localFin: false, remoteFin: false };
  }

  // Inbound: DATA -> socket; credit goes back once the socket has taken it.
  function deliver(s, payload) {
    if (payload.length === 0 || payload.length > s.recvAvailable) return protocol('credit-exceeded');
    s.recvAvailable -= payload.length;
    if (!s.socket || s.socketClosed) return;
    s.socket.write(payload, () => {
      if (streams.get(s.id) !== s) return;
      s.unacked += payload.length;
      if (s.unacked >= CREDIT_BATCH || s.socket.writableLength === 0) {
        s.recvAvailable += s.unacked; send(FRAME.CREDIT, s.id, credit(s.unacked)); s.unacked = 0;
      }
    });
  }

  async function accept(s) {
    const handler = Object.hasOwn(services, s.service) ? services[s.service] : null;
    if (typeof handler !== 'function') return rejectStream(s, 'unknown-service');
    let socket = null;
    try { socket = await handler({ service: s.service, stream: s.id }); } catch { socket = null; }
    if (closed || streams.get(s.id) !== s) { socket?.destroy?.(); return; }
    if (!socket) return rejectStream(s, 'unavailable');
    s.accepted = true;
    send(FRAME.ACCEPT, s.id);
    attach(s, socket);
  }
  function rejectStream(s, reason) {
    remove(s);
    send(FRAME.REJECT, s.id, Buffer.from(reason));
  }

  function onFrame({ type, stream, payload }) {
    if (!helloReceived) {
      if (type !== FRAME.HELLO || stream !== 0 || payload.toString('latin1') !== CHANNEL_VERSION) return protocol('hello-invalid');
      helloReceived = true;
      if (!helloSent) { helloSent = true; send(FRAME.HELLO, 0, Buffer.from(CHANNEL_VERSION)); }
      try { onReady(); } catch { /* a consumer fault cannot break the channel */ }
      return;
    }
    if (type === FRAME.HELLO || stream === 0) return protocol('frame-unexpected');
    const s = streams.get(stream);
    switch (type) {
      case FRAME.OPEN: {
        if (role !== 'host' || stream % 2 !== 1 || s) return protocol('open-invalid');
        const service = payload.toString('latin1');
        if (!SERVICE.test(service)) return protocol('service-invalid');
        const fresh = newStream(stream, service);
        if (streams.size >= maxStreams) { send(FRAME.REJECT, stream, Buffer.from('busy')); return; }
        streams.set(stream, fresh);
        void accept(fresh);
        return;
      }
      case FRAME.ACCEPT:
        if (role !== 'agent' || !s || s.accepted || payload.length) return protocol('accept-invalid');
        s.accepted = true; pump(s); return;
      case FRAME.REJECT:
        if (role !== 'agent' || !s || s.accepted || !REASON.test(payload.toString('latin1'))) return protocol('reject-invalid');
        remove(s); s.socket?.destroy(); return;
      case FRAME.DATA:
        if (!s) return; // a stream we already reset; its in-flight data is dropped
        if (!s.accepted || s.remoteFin) return protocol('data-invalid');
        return deliver(s, payload);
      case FRAME.CREDIT: {
        if (!s) return;
        if (!s.accepted || payload.length !== 4) return protocol('credit-invalid');
        const n = payload.readUInt32BE(0);
        if (n === 0 || s.sendCredit + n > MAX_WINDOW) return protocol('credit-invalid');
        s.sendCredit += n; pump(s); return;
      }
      case FRAME.FIN:
        if (!s) return;
        if (!s.accepted || s.remoteFin || payload.length) return protocol('fin-invalid');
        s.remoteFin = true; s.socket?.end(); finishIfDone(s); return;
      case FRAME.RESET:
        if (!s) return;
        if (payload.length) return protocol('reset-invalid');
        reset(s, false); return;
    }
  }

  function onData(bytes) {
    if (closed) return;
    let frames;
    try { frames = decoder.push(bytes); } catch (error) { return close(error); }
    for (const frame of frames) { if (closed) return; onFrame(frame); }
  }
  input.on('data', onData);
  input.on('end', () => close(null));
  input.on('error', () => close(fail('input-failed', 'WSL_CHANNEL_IO')));
  output.on?.('error', () => close(fail('output-failed', 'WSL_CHANNEL_IO')));

  if (role === 'agent') { helloSent = true; send(FRAME.HELLO, 0, Buffer.from(CHANNEL_VERSION)); }

  return Object.freeze({
    /** Agent only: carry a local connection to `service` on the host. */
    open(service, socket) {
      if (role !== 'agent' || closed || !SERVICE.test(service) || !socket) throw fail('open-refused', 'WSL_CHANNEL_INVALID');
      if (streams.size >= maxStreams || nextStream > 0xfffffffd) { socket.destroy(); return null; }
      const s = newStream(nextStream, service); nextStream += 2;
      streams.set(s.id, s);
      attach(s, socket);
      send(FRAME.OPEN, s.id, Buffer.from(service));
      return s.id;
    },
    close: () => close(null),
    snapshot: () => ({ closed, ready: helloReceived, streams: streams.size, outputBlocked,
      buffered: decoder.buffered() }),
  });
}
