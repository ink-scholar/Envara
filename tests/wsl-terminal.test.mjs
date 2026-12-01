// The Windows side of the WSL terminal fence, without WSL: the distro's
// processes are replaced by in-process stand-ins, and every route is a local
// TCP server bound to port 0.
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { EventEmitter, once } from 'node:events';
import { PassThrough } from 'node:stream';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { createWslChannel } from '../electron/wsl-channel.mjs';
import { MAX_CONNECT_HEAD, basicAuthorization, createRouteConnector, rewriteConnectHead, routeFromProxyUrl } from '../electron/wsl-route.mjs';
import { UPDATE_SCRIPT, WslDistro, decodeWslText, parseDistroList, rootArgs, wslProcessEnvironment } from '../electron/wsl-distro.mjs';
import { WslEnvironmentManager, wslEnvironmentName } from '../electron/wsl-environment.mjs';
import { TerminalWslFence, wslTimezone, wslWorkingFolder } from '../electron/terminal-wsl-fence.mjs';

const head = text => Buffer.from(text.replaceAll('\n', '\r\n'), 'latin1');

test('only one well-formed CONNECT passes, with the route credentials replacing any sent', () => {
  const out = rewriteConnectHead(head('CONNECT api.example:443 HTTP/1.1\nHost: api.example:443\nProxy-Authorization: Basic stolen\n\n'), 'Basic cm91dGU6cGFzcw==').toString('latin1');
  assert.equal(out, 'CONNECT api.example:443 HTTP/1.1\r\nHost: api.example:443\r\nProxy-Authorization: Basic cm91dGU6cGFzcw==\r\n\r\n');
  assert.equal(rewriteConnectHead(head('CONNECT [2001:db8::1]:8443 HTTP/1.0\n\n')).toString('latin1'), 'CONNECT [2001:db8::1]:8443 HTTP/1.0\r\n\r\n');
  for (const bad of ['GET http://x/ HTTP/1.1\n\n', 'CONNECT x HTTP/1.1\n\n', 'CONNECT x:0 HTTP/1.1\n\n', 'CONNECT x:70000 HTTP/1.1\n\n',
    'CONNECT a b:1 HTTP/1.1\n\n', 'CONNECT x:1 HTTP/2\n\n', 'CONNECT x:1 HTTP/1.1\nbad header\n\n', 'CONNECT x:1 HTTP/1.1\n'])
    assert.throws(() => rewriteConnectHead(head(bad)), { code: 'WSL_ROUTE_REQUEST_INVALID' }, bad);
  assert.equal(basicAuthorization('u', 'p:w'), `Basic ${Buffer.from('u:p:w').toString('base64')}`);
  assert.equal(basicAuthorization(null, null), null);
  assert.deepEqual(routeFromProxyUrl('http://runtime-user:p%40ss@127.0.0.1:51234'), { host: '127.0.0.1', port: 51234, username: 'runtime-user', password: 'p@ss' });
  assert.throws(() => routeFromProxyUrl('socks5://127.0.0.1:1080'), /HTTP proxy/);
  assert.throws(() => createRouteConnector({ host: '10.0.0.1', port: 8080 }), /loopback/);
});

/** A stand-in for the environment's route: records the head, answers 200, then echoes. */
async function routeServer(t) {
  const heads = [];
  const server = net.createServer({ allowHalfOpen: true }, socket => {
    let buffered = Buffer.alloc(0);
    const onData = bytes => {
      buffered = Buffer.concat([buffered, bytes]);
      const end = buffered.indexOf('\r\n\r\n');
      if (end < 0) return;
      socket.off('data', onData);
      heads.push(buffered.subarray(0, end + 4).toString('latin1'));
      socket.write('HTTP/1.1 200 Connection established\r\n\r\n');
      const rest = buffered.subarray(end + 4);
      if (rest.length) socket.write(rest);
      socket.pipe(socket);
    };
    socket.on('data', onData);
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => server.close());
  return { port: server.address().port, heads };
}

test('a route stream reaches the loopback route with credentials added on the Windows side', async t => {
  const route = await routeServer(t);
  const connect = createRouteConnector({ port: route.port, username: 'runtime-user', password: 'runtime-password' });
  const stream = await connect();
  const received = [];
  stream.on('data', d => received.push(d));
  stream.write('CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\nhello');
  stream.end(' world');
  await once(stream, 'end');
  assert.equal(route.heads[0], `CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\nProxy-Authorization: Basic ${Buffer.from('runtime-user:runtime-password').toString('base64')}\r\n\r\n`);
  assert.equal(Buffer.concat(received).toString(), 'HTTP/1.1 200 Connection established\r\n\r\nhello world');
});

test('anything but CONNECT, or an endless head, is cut off before reaching the route', async t => {
  const route = await routeServer(t);
  const connect = createRouteConnector({ port: route.port });
  for (const payload of ['GET http://example/ HTTP/1.1\r\nHost: example\r\n\r\n', 'X'.repeat(MAX_CONNECT_HEAD + 10)]) {
    const stream = await connect();
    const closed = new Promise(resolve => stream.on('close', resolve));
    stream.on('error', () => {});
    stream.write(payload);
    await closed;
  }
  assert.equal(route.heads.length, 0);
  // A route that is not listening rejects the stream instead of hanging.
  const closed = net.createServer(); closed.listen(0, '127.0.0.1'); await once(closed, 'listening');
  const port = closed.address().port; closed.close(); await once(closed, 'close');
  assert.equal(await createRouteConnector({ port })(), null);
});

test('wsl.exe output and arguments', () => {
  assert.deepEqual(parseDistroList(decodeWslText(Buffer.from('\uFEFFFedoraLinux-45\r\nEnvara\r\n', 'utf16le'))), ['FedoraLinux-45', 'Envara']);
  assert.equal(decodeWslText(Buffer.from('envctl 1\n')), 'envctl 1\n');
  assert.deepEqual(rootArgs('Envara', ['/opt/envara/envctl', 'exec', 'a b', '']), ['-d', 'Envara', '-u', 'root', '--exec', '/opt/envara/envctl', 'exec', 'a b', '']);
  assert.throws(() => rootArgs('Envara', []), /Invalid/);
  assert.throws(() => rootArgs('Envara', ['x\0y']), /Invalid/);
  const env = wslProcessEnvironment({ SystemRoot: 'C:\\Windows', Path: 'C:\\evil', HTTPS_PROXY: 'http://u:p@127.0.0.1:1', WSLENV: 'HTTPS_PROXY/u', USERPROFILE: 'C:\\Users\\a' });
  assert.deepEqual(env, { SystemRoot: 'C:\\Windows', USERPROFILE: 'C:\\Users\\a', PATH: 'C:\\Windows\\System32', WSLENV: '' });
});

/** spawn() stand-in: records argv and answers like wsl.exe would. */
function fakeSpawn(answer) {
  const calls = [];
  const spawn = (file, args, options) => {
    const call = { file, args, env: options.env, stdin: [] };
    calls.push(call);
    const child = new EventEmitter();
    child.stdin = new PassThrough(); child.stdout = new PassThrough(); child.stderr = new PassThrough();
    child.stdin.on('data', d => call.stdin.push(d));
    child.kill = () => {};
    const finish = () => {
      const { code = 0, stdout = '', stderr = '' } = answer(args, Buffer.concat(call.stdin)) ?? {};
      child.stdout.end(stdout); child.stderr.end(stderr); setImmediate(() => child.emit('close', code));
    };
    // Commands that read stdin answer once it has ended.
    child.stdin.on('finish', () => setImmediate(finish));
    return child;
  };
  return { spawn, calls };
}

const ENVARA = ['/opt/envara/envctl', '/opt/envara/envara-wsl-agent', '/opt/envara/mihomo', '/etc/wsl.conf', '/etc/profile.d/envara.sh', '/opt/envara/bin/claude'];
const digest = text => createHash('sha256').update(text).digest('hex');
function rootfsManifest(rootfsSha, files) {
  const [envctl, agent, mihomo, wslConf, profile, claudeWrapper] = ENVARA.map(file => digest(files[file]));
  return { schema: 'envara.wsl-rootfs', schemaVersion: 1, rootfs: { sha256: rootfsSha },
    envara: { envctl: { version: 2, sha256: envctl }, agent: { sha256: agent }, mihomo: { sha256: mihomo }, wslConf, profile, claudeWrapper } };
}
/** A distro stand-in whose Envara files can drift and be updated. */
function driftingDistro(dir, bundledFiles) {
  const state = { installed: false, files: null };
  const { spawn, calls } = fakeSpawn((args, stdin) => {
    if (args[0] === '--list') return { stdout: Buffer.from(state.installed ? 'Envara\r\n' : 'Other\r\n', 'utf16le') };
    if (args[0] === '--import') { state.installed = true; state.files = { ...bundledFiles }; return {}; }
    if (args[0] === '--terminate') return {};
    if (args.includes('/usr/bin/sha256sum')) return { stdout: ENVARA.filter(file => state.files[file] != null).map(file => `${digest(state.files[file])}  ${file}`).join('\n') + '\n' };
    if (args.includes('/bin/sh') && args.at(-2) === 'envara-update') {
      if (stdin.toString() !== 'rootfs bytes') return { code: 1, stderr: 'not the rootfs' };
      state.files = { ...bundledFiles }; return { stdout: 'updated\n' };
    }
    return { code: 1 };
  });
  return { spawn, calls, state };
}

test('the distro is imported only from a rootfs that matches its manifest, then checked file by file', async t => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'envara-wsl-distro-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const rootfsPath = path.join(dir, 'rootfs.tar.gz'), manifestPath = path.join(dir, 'rootfs.json');
  await writeFile(rootfsPath, 'rootfs bytes');
  const files = Object.fromEntries(ENVARA.map(file => [file, `content of ${file}`]));
  await writeFile(manifestPath, JSON.stringify(rootfsManifest(digest('rootfs bytes'), files)));
  const { spawn, calls, state } = driftingDistro(dir, files);
  const distro = new WslDistro({ executable: 'wsl.exe', installDir: path.join(dir, 'distro'), rootfsPath, manifestPath, spawn, environment: { SystemRoot: 'C:\\Windows' } });
  assert.deepEqual(await distro.status(), { wsl: true, installed: false });
  assert.deepEqual(await distro.import(), { version: 2 });
  assert.deepEqual(calls[1].args, ['--import', 'Envara', path.join(dir, 'distro'), rootfsPath, '--version', '2']);
  assert.deepEqual(calls[2].args, ['-d', 'Envara', '-u', 'root', '--exec', '/usr/bin/sha256sum', ...ENVARA]);
  assert.ok(calls.every(call => call.env.WSLENV === ''));
  assert.deepEqual(await distro.status(), { wsl: true, installed: true });
  assert.deepEqual(await distro.outdatedFiles(), []);

  // A file that differs, or is missing, makes the distro outdated.
  state.files['/opt/envara/envctl'] = 'an older envctl';
  delete state.files['/etc/profile.d/envara.sh'];
  assert.deepEqual(await distro.outdatedFiles(), ['/opt/envara/envctl', '/etc/profile.d/envara.sh']);
  await assert.rejects(distro.verify(), { code: 'WSL_DISTRO_OUTDATED' });

  await writeFile(manifestPath, JSON.stringify(rootfsManifest('0'.repeat(64), files)));
  await assert.rejects(distro.import(), { code: 'WSL_ROOTFS_INVALID' });
  const { envara, ...incomplete } = rootfsManifest(digest('rootfs bytes'), files);
  await writeFile(manifestPath, JSON.stringify({ ...incomplete, envara: { envctl: envara.envctl } }));
  await assert.rejects(distro.manifest(), { code: 'WSL_ROOTFS_INVALID' });
});

test('an update replaces only Envara\'s files, from the bundled rootfs, then restarts and rechecks the distro', async t => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'envara-wsl-update-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const rootfsPath = path.join(dir, 'rootfs.tar.gz'), manifestPath = path.join(dir, 'rootfs.json');
  await writeFile(rootfsPath, 'rootfs bytes');
  const files = Object.fromEntries(ENVARA.map(file => [file, `new ${file}`]));
  await writeFile(manifestPath, JSON.stringify(rootfsManifest(digest('rootfs bytes'), files)));
  const { spawn, calls, state } = driftingDistro(dir, files);
  state.installed = true;
  state.files = Object.fromEntries(ENVARA.map(file => [file, `old ${file}`]));
  const distro = new WslDistro({ executable: 'wsl.exe', installDir: path.join(dir, 'distro'), rootfsPath, manifestPath, spawn, environment: {} });
  assert.equal((await distro.outdatedFiles()).length, 6);
  assert.deepEqual(await distro.update(), { version: 2 });
  const update = calls.find(call => call.args.includes('envara-update'));
  assert.deepEqual(update.args.slice(0, 8), ['-d', 'Envara', '-u', 'root', '--exec', '/bin/sh', '-c', UPDATE_SCRIPT]);
  // The checks name every Envara file with the manifest digest, relative to the staging directory.
  assert.equal(update.args.at(-1), ENVARA.map(file => `${digest(files[file])}  .${file}`).join('\n') + '\n');
  assert.equal(Buffer.concat(update.stdin).toString(), 'rootfs bytes');
  const order = calls.map(call => call.args.includes('envara-update') ? 'update' : call.args[0] === '--terminate' ? 'terminate' : call.args.includes('/usr/bin/sha256sum') ? 'check' : 'other');
  assert.deepEqual(order, ['check', 'update', 'terminate', 'check']);
  assert.deepEqual(await distro.outdatedFiles(), []);
  // A rootfs that no longer matches its manifest is never sent.
  await writeFile(rootfsPath, 'altered');
  await assert.rejects(distro.update(), { code: 'WSL_ROOTFS_INVALID' });
});

/** A distro whose `envctl serve` is an in-process agent; each serve gets a fake child. */
function agentDistro({ helloDelayMs = 0 } = {}) {
  const serves = [];
  const distro = {
    name: 'Envara', executable: 'wsl.exe', environment: { WSLENV: '' },
    spawn(command) {
      const child = new EventEmitter();
      child.stdin = new PassThrough(); child.stdout = new PassThrough(); child.stderr = new PassThrough();
      const exit = code => { if (child.exited) return; child.exited = true; child.stdout.end(); setImmediate(() => child.emit('close', code)); };
      const agent = { command, child, exit, channel: null };
      child.kill = () => { clearTimeout(agent.timer); exit(1); };
      agent.timer = setTimeout(() => {
        agent.channel = createWslChannel({ role: 'agent', input: child.stdin, output: child.stdout, onClose: () => exit(0) });
      }, helloDelayMs);
      serves.push(agent);
      return child;
    },
  };
  return { distro, serves };
}

const settle = () => new Promise(resolve => setTimeout(resolve, 20));

test('one serve process per environment, shared by its terminals and stopped with the last one', async t => {
  const route = await routeServer(t);
  const { distro, serves } = agentDistro();
  const manager = new WslEnvironmentManager({ distro });
  t.after(() => manager.close());
  const r = { host: '127.0.0.1', port: route.port, username: 'u', password: 'p' };
  const [a, b] = await Promise.all([manager.acquire('profile_a', r), manager.acquire('profile_a', r)]);
  assert.equal(serves.length, 1);
  assert.equal(a.name, wslEnvironmentName('profile_a'));
  assert.deepEqual(serves[0].command, ['/opt/envara/envctl', 'serve', a.name]);
  // A program in the environment opens the route through the agent.
  const [local, remote] = (() => { const x = new PassThrough(), y = new PassThrough(); return [x, y]; })();
  const duplex = Object.assign(new (await import('node:stream')).Duplex({ read() {}, write(chunk, _e, cb) { remote.write(chunk); cb(); }, final(cb) { remote.end(); cb(); } }), {});
  local.on('data', d => duplex.push(d));
  serves[0].channel.open('route', duplex);
  local.write('CONNECT example.com:443 HTTP/1.1\r\n\r\n');
  const reply = await new Promise(resolve => remote.once('data', d => resolve(d.toString())));
  assert.match(reply, /^HTTP\/1\.1 200/);
  assert.match(route.heads[0], /Proxy-Authorization: Basic /);
  await a.release(); await settle();
  assert.equal(serves[0].child.exited, undefined);
  await b.release();
  assert.equal(serves[0].child.exited, true);
  // The next terminal starts the environment again.
  const c = await manager.acquire('profile_a', r);
  assert.equal(serves.length, 2);
  await assert.rejects(manager.acquire('profile_a', { ...r, port: r.port + 1 }), { code: 'WSL_ENVIRONMENT_ROUTE_CHANGED' });
  await c.release();
});

test('an environment that ends on its own tells every terminal; one that never answers times out', async t => {
  const { distro, serves } = agentDistro();
  const manager = new WslEnvironmentManager({ distro });
  t.after(() => manager.close());
  const failures = [];
  const route = { host: '127.0.0.1', port: 9, username: null, password: null };
  await manager.acquire('profile_b', route, { onFailure: error => failures.push(error.code) });
  await manager.acquire('profile_b', route, { onFailure: error => failures.push(error.code) });
  serves[0].child.stderr.write('envctl: Mihomo did not start\n');
  serves[0].exit(64);
  await settle();
  assert.deepEqual(failures, ['WSL_ENVIRONMENT_LOST', 'WSL_ENVIRONMENT_LOST']);
  assert.deepEqual(manager.running(), []);

  const slow = agentDistro({ helloDelayMs: 10000 });
  const impatient = new WslEnvironmentManager({ distro: slow.distro, readyTimeoutMs: 50, stopTimeoutMs: 50 });
  t.after(() => impatient.close());
  const late = [];
  await assert.rejects(impatient.acquire('profile_c', route, { onFailure: () => late.push('notified') }), { code: 'WSL_ENVIRONMENT_TIMEOUT' });
  assert.deepEqual(late, []);
  for (let i = 0; i < 50 && !slow.serves[0].child.exited; i++) await settle();
  assert.equal(slow.serves[0].child.exited, true);
});

test('the fence turns a terminal launch into envctl exec inside the environment', async t => {
  const { distro } = agentDistro();
  const manager = new WslEnvironmentManager({ distro });
  t.after(() => manager.close());
  const fence = new TerminalWslFence({ distro, environments: manager });
  const launch = await fence.wrap({ executable: 'powershell.exe', args: [], environment: { HTTPS_PROXY: 'x' } },
    { routePort: 51234, endpoint: 'http://u:p@127.0.0.1:51234', profileId: 'profile_a', cwd: 'C:\\Users\\Admin\\项目 一', timezone: 'Asia/Tokyo' });
  assert.equal(launch.executable, 'wsl.exe');
  assert.deepEqual(launch.args, ['-d', 'Envara', '-u', 'root', '--exec', '/opt/envara/envctl', 'exec', wslEnvironmentName('profile_a'), 'Asia/Tokyo', 'C:\\Users\\Admin\\项目 一']);
  assert.deepEqual(launch.environment, { WSLENV: '' });
  await launch.release();
  await assert.rejects(fence.wrap({}, { routePort: 8080, endpoint: 'http://proxy.example:8080', profileId: 'p', cwd: 'C:\\x', timezone: 'UTC' }), { code: 'TERMINAL_NETWORK_FENCE_UNAVAILABLE' });
  for (const cwd of ['\\\\server\\share', 'C:\\a\\..\\b', 'C:/a', 'relative', 'C:\\a\nb']) assert.throws(() => wslWorkingFolder(cwd), { code: 'TERMINAL_UNSAFE_PATH' }, cwd);
  for (const zone of ['../etc/passwd', 'Asia/Tokyo; rm', '']) assert.throws(() => wslTimezone(zone), { code: 'TERMINAL_TIMEZONE_UNAVAILABLE' }, zone);
});
