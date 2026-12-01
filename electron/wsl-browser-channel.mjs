// Windows end of a Claude Code session's browser MCP in the Linux environment.
// Inside the environment, Claude starts `envara-wsl-agent connect`, which sends
// the session token as the first line and then the MCP stdio stream. Each such
// connection arrives here as one channel stream named "browser". The token
// must belong to a running session; the stream is then served by the same
// MCP loop as on macOS, calling that session's browser broker directly.
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { Duplex, PassThrough, Writable } from 'node:stream';
import { runBrowserMcp } from './terminal-browser-mcp.mjs';

const TOKEN = /^[a-f0-9]{64}$/;

/** Session tokens for the browser service; each maps to its broker call. */
export class WslBrowserSessions {
  constructor() { this.sessions = new Map(); }

  /** Registers a session's broker `call`; returns its token and how to revoke it. */
  register(call) {
    if (typeof call !== 'function') throw new TypeError('A browser call is required.');
    const token = randomBytes(32).toString('hex');
    this.sessions.set(token, call);
    return { token, revoke: () => { this.sessions.delete(token); } };
  }

  lookup(token) {
    if (typeof token !== 'string' || !TOKEN.test(token)) return null;
    for (const [known, call] of this.sessions) {
      if (timingSafeEqual(Buffer.from(known), Buffer.from(token))) return call;
    }
    return null;
  }

  /** A channel service handler: one Duplex per "browser" stream. */
  service() { return async () => new BrowserStream(token => this.lookup(token)); }
}

class BrowserStream extends Duplex {
  constructor(lookup) {
    super({ allowHalfOpen: true });
    this.lookup = lookup; this.head = ''; this.input = null;
  }
  _write(chunk, encoding, callback) {
    if (this.input) return this.input.write(chunk, callback);
    this.head += chunk.toString('latin1');
    const end = this.head.indexOf('\n');
    if (end < 0) return this.head.length > 80 ? callback(new Error('Invalid browser token line.')) : callback();
    const call = this.lookup(this.head.slice(0, end));
    // An unknown or ended session gets nothing back, not even an error message.
    if (!call) return callback(new Error('Unknown browser session.'));
    const rest = Buffer.from(this.head.slice(end + 1), 'latin1');
    this.head = '';
    this.input = new PassThrough();
    const output = new Writable({ write: (data, _encoding, done) => { this.push(data); done(); } });
    runBrowserMcp({ input: this.input, output, transport: payload => call(payload) })
      .catch(() => {}).finally(() => this.push(null));
    if (rest.length) this.input.write(rest);
    callback();
  }
  _final(callback) { this.input?.end(); if (!this.input) this.push(null); callback(); }
  _read() {}
  _destroy(error, callback) { this.input?.destroy(); callback(error); }
}
