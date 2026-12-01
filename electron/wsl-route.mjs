// Windows end of an environment's route out of WSL. Each channel stream named
// "route" carries one connection from the environment's Mihomo, which speaks
// HTTP CONNECT to its proxy "route". Here that connection reaches the
// environment's loopback route (the managed core listener or the session's
// bridge). The route's credentials are added on this side, so they never enter
// the distro, and anything but a single well-formed CONNECT is refused.
import net from 'node:net';
import { Duplex } from 'node:stream';

export const MAX_CONNECT_HEAD = 16 * 1024;
const HEADER = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+:[\t ]*[^\r\n\0]*$/;
const fail = message => Object.assign(new Error(message), { code: 'WSL_ROUTE_REQUEST_INVALID' });

function validAuthority(value) {
  const m = /^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]{1,253}):(\d{1,5})$/.exec(value);
  if (!m) return false;
  const port = Number(m[2]);
  if (port < 1 || port > 65535) return false;
  return m[1].startsWith('[') ? net.isIPv6(m[1].slice(1, -1)) : !m[1].startsWith('.') && !m[1].endsWith('-');
}

/** The rewritten request head, or an error for anything but one CONNECT. */
export function rewriteConnectHead(head, authorization = null) {
  const text = head.toString('latin1');
  if (!text.endsWith('\r\n\r\n')) throw fail('Incomplete request head.');
  const lines = text.slice(0, -4).split('\r\n');
  const request = /^CONNECT (\S+) HTTP\/1\.[01]$/.exec(lines[0]);
  if (!request || !validAuthority(request[1])) throw fail('Only CONNECT to host:port is allowed.');
  const headers = lines.slice(1);
  if (headers.some(line => !HEADER.test(line))) throw fail('Malformed request header.');
  const kept = headers.filter(line => !/^proxy-authorization\s*:/i.test(line));
  if (authorization) kept.push(`Proxy-Authorization: ${authorization}`);
  return Buffer.from(`${lines[0]}\r\n${kept.map(line => `${line}\r\n`).join('')}\r\n`, 'latin1');
}

export function basicAuthorization(username, password) {
  if (!username && !password) return null;
  return `Basic ${Buffer.from(`${username ?? ''}:${password ?? ''}`, 'utf8').toString('base64')}`;
}

class RouteStream extends Duplex {
  constructor(upstream, authorization) {
    super({ allowHalfOpen: true });
    this.upstream = upstream; this.authorization = authorization;
    this.head = []; this.headBytes = 0; this.headDone = false; this.upstreamEnded = false;
    upstream.on('data', bytes => { if (!this.push(bytes)) upstream.pause(); });
    upstream.on('end', () => { this.upstreamEnded = true; this.push(null); });
    upstream.on('error', error => this.destroy(error));
    upstream.on('close', () => { if (!this.upstreamEnded) this.destroy(); });
  }
  _write(chunk, encoding, callback) {
    if (this.headDone) return this.upstream.write(chunk, callback);
    this.head.push(chunk); this.headBytes += chunk.length;
    const buffered = Buffer.concat(this.head);
    const end = buffered.indexOf('\r\n\r\n');
    if (end < 0) return this.headBytes > MAX_CONNECT_HEAD ? callback(fail('Request head too large.')) : callback();
    if (end + 4 > MAX_CONNECT_HEAD) return callback(fail('Request head too large.'));
    let head;
    try { head = rewriteConnectHead(buffered.subarray(0, end + 4), this.authorization); } catch (error) { return callback(error); }
    this.headDone = true; this.head = null;
    this.upstream.write(Buffer.concat([head, buffered.subarray(end + 4)]), callback);
  }
  _final(callback) { this.upstream.end(); callback(); }
  _read() { this.upstream.resume(); }
  _destroy(error, callback) { this.upstream.destroy(); callback(error); }
}

/** A channel service handler that opens one route connection per stream. */
export function createRouteConnector({ host = '127.0.0.1', port, username = null, password = null, connectTimeoutMs = 10000, connect = net.connect }) {
  if (!['127.0.0.1', '::1'].includes(host)) throw new TypeError('The WSL route must be a loopback listener.');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new TypeError('Invalid route port.');
  const authorization = basicAuthorization(username, password);
  return () => new Promise(resolve => {
    const upstream = connect({ host, port, allowHalfOpen: true });
    const timer = setTimeout(() => { upstream.destroy(); resolve(null); }, connectTimeoutMs);
    upstream.once('error', () => { clearTimeout(timer); resolve(null); });
    upstream.once('connect', () => { clearTimeout(timer); upstream.pause(); resolve(new RouteStream(upstream, authorization)); });
  });
}

/** Route settings from the terminal's loopback HTTP proxy URL. */
export function routeFromProxyUrl(endpoint) {
  const url = new URL(endpoint);
  if (url.protocol !== 'http:') throw new TypeError('The WSL route must be an HTTP proxy.');
  const host = url.hostname === 'localhost' ? '127.0.0.1' : url.hostname.replace(/^\[|\]$/g, '');
  return { host, port: Number(url.port || 80), username: decodeURIComponent(url.username) || null, password: decodeURIComponent(url.password) || null };
}
