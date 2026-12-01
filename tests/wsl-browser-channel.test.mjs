// A Claude Code session's browser MCP in the Windows Linux environment: the
// token-gated channel stream and the broker's direct transport. In-process
// only; no browser, socket or WSL.
import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import os from 'node:os';
import path from 'node:path';
import { mkdtemp, rm } from 'node:fs/promises';
import { WslBrowserSessions } from '../electron/wsl-browser-channel.mjs';
import { TerminalBrowserBroker } from '../electron/terminal-browser-broker.mjs';

/** Writes `chunks` into a fresh browser stream; resolves with every line it answered. */
async function converse(sessions, chunks, { end = true } = {}) {
  const stream = await sessions.service()({ service: 'browser', stream: 1 });
  const replies = [];
  let buffered = '';
  stream.on('data', data => { buffered += data; let i; while ((i = buffered.indexOf('\n')) >= 0) { replies.push(JSON.parse(buffered.slice(0, i))); buffered = buffered.slice(i + 1); } });
  const closed = new Promise(resolve => { stream.on('end', () => resolve('end')); stream.on('close', () => resolve('close')); stream.on('error', () => resolve('error')); });
  for (const chunk of chunks) stream.write(chunk);
  if (end) stream.end();
  return { replies, outcome: await closed };
}

test('a session token opens the MCP stream; every message reaches that session only', async () => {
  const sessions = new WslBrowserSessions();
  const seen = [];
  const a = sessions.register(async request => { seen.push(['a', request.method]); return { jsonrpc: '2.0', id: request.id, result: { session: 'a' } }; });
  sessions.register(async request => { seen.push(['b', request.method]); return { jsonrpc: '2.0', id: request.id, result: { session: 'b' } }; });
  assert.match(a.token, /^[a-f0-9]{64}$/);
  // The token line may arrive split, and share a chunk with the first message.
  const { replies, outcome } = await converse(sessions, [a.token.slice(0, 20), `${a.token.slice(20)}\n{"jsonrpc":"2.0","id":1,"method":"initialize"}\n`,
    '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n']);
  assert.equal(outcome, 'end');
  assert.deepEqual(replies, [{ jsonrpc: '2.0', id: 1, result: { session: 'a' } }, { jsonrpc: '2.0', id: 2, result: { session: 'a' } }]);
  assert.deepEqual(seen, [['a', 'initialize'], ['a', 'tools/list']]);
});

test('an unknown, revoked or malformed token gets nothing back', async () => {
  const sessions = new WslBrowserSessions();
  const calls = [];
  const live = sessions.register(async request => { calls.push(request); return { jsonrpc: '2.0', id: request.id, result: {} }; });
  const message = '{"jsonrpc":"2.0","id":1,"method":"initialize"}\n';
  for (const first of ['0'.repeat(64), live.token.toUpperCase(), 'not a token', 'x'.repeat(200)]) {
    const { replies, outcome } = await converse(sessions, [`${first}\n${message}`]);
    assert.deepEqual(replies, [], first.slice(0, 10));
    assert.notEqual(outcome, 'end');
  }
  live.revoke();
  const after = await converse(sessions, [`${live.token}\n${message}`]);
  assert.deepEqual(after.replies, []);
  assert.deepEqual(calls, []);
  // A first line that never ends is cut off too.
  const endless = await converse(sessions, ['f'.repeat(81)], { end: false });
  assert.equal(endless.outcome, 'error');
});

test('the broker\'s direct transport answers MCP without any socket, and stops when disposed', async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-broker-direct-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const context = { id: 'prof_a', proxyId: 'node_a', proxy: { protocol: 'http', host: '127.0.0.1', port: 19321 },
    managedRoute: { profileId: 'prof_a', proxyId: 'node_a', coreGeneration: 'g', corePid: 1, routeIdentity: 'r' }, network: { ok: true, ip: '198.51.100.1' } };
  const service = { snapshot: async () => ({ profiles: [{ id: 'prof_a', name: 'Fixture', proxyId: 'node_a' }] }), resolveWorkspaceContext: async () => structuredClone(context) };
  const broker = new TerminalBrowserBroker({ service, dataDir: root, nodeExecutable: process.execPath });
  const binding = await broker.createSession({ sessionId: 'term_direct', profileId: 'prof_a', browserProfileId: 'prof_a', context, transport: 'direct' });
  assert.equal(binding.mcpServer, undefined);
  assert.equal(binding.environment, undefined);
  const hello = await binding.call({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } });
  assert.equal(hello.result.serverInfo.name, 'envara-browser');
  const tools = await binding.call({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.ok(tools.result.tools.some(tool => tool.name === 'browser_navigate'));
  await binding.dispose();
  await assert.rejects(binding.call({ jsonrpc: '2.0', id: 3, method: 'tools/list' }), { code: 'CLAUDE_BROWSER_SESSION_ENDED' });
  await assert.rejects(broker.createSession({ sessionId: 'term_x', profileId: 'prof_a', browserProfileId: 'prof_a', context, transport: 'tcp' }), { code: 'CLAUDE_BROWSER_INVALID_BINDING' });
});
