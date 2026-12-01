// Setting up, removing and purging the Envara Linux environment (Windows),
// without WSL: the distro is an in-process stand-in. The chooser block is
// rendered with fixture state only.
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { TerminalWslFence } from '../electron/terminal-wsl-fence.mjs';
import { wslEnvironmentName } from '../electron/wsl-environment.mjs';
import { TERMINAL_METHODS, TerminalController } from '../electron/terminal-controller.mjs';
import { verifyWslRootfs } from '../scripts/verify-wsl-rootfs.mjs';
import { WSL_ROOTFS } from '../scripts/prepare-wsl-rootfs.mjs';
import { translate } from '../src/i18n.mjs';

/** A distro stand-in: records commands and keeps an installed flag. */
function fakeDistro({ wsl = true, installed = false, bundled = true, purgeCode = 0, outdated = [] } = {}) {
  const calls = [];
  const distro = {
    name: 'Envara', executable: 'wsl.exe', environment: {}, installed, calls, outdated,
    outdatedFiles: async () => distro.outdated,
    update: async () => { calls.push('update'); distro.outdated = []; return { version: 2 }; },
    bundled: async () => bundled,
    status: async () => ({ wsl, installed: distro.installed }),
    import: async () => { calls.push('import'); distro.installed = true; return { version: 2 }; },
    verify: async () => { calls.push('verify'); return { version: 2 }; },
    unregister: async () => { calls.push('unregister'); distro.installed = false; },
    run: async args => { calls.push(args.slice(5).join(' ')); return { code: purgeCode, stdout: Buffer.from(''), stderr: Buffer.from(purgeCode ? 'boom' : '') }; },
  };
  return distro;
}
const environments = (running = []) => ({ running: () => running, close: async () => {} });

test('status is read-only; setup imports only on request and only what is bundled', async () => {
  const distro = fakeDistro();
  const fence = new TerminalWslFence({ distro, environments: environments() });
  assert.deepEqual(await fence.status(), { supported: true, bundled: true, wsl: true, installed: false, outdated: false, running: 0 });
  assert.deepEqual(distro.calls, []);
  assert.equal((await fence.setup()).installed, true);
  assert.deepEqual(distro.calls, ['import']);
  assert.equal(await fence.available(), true);
  // Set up again: nothing is imported twice, the installed one is checked.
  await fence.setup();
  assert.deepEqual(distro.calls, ['import', 'verify']);

  await assert.rejects(new TerminalWslFence({ distro: fakeDistro({ wsl: false }), environments: environments() }).setup(), { code: 'WSL_UNAVAILABLE' });
  await assert.rejects(new TerminalWslFence({ distro: fakeDistro({ bundled: false }), environments: environments() }).setup(), { code: 'WSL_ROOTFS_MISSING' });
});

test('removal unregisters only when no environment runs, and the next terminal is unfenced again', async () => {
  const distro = fakeDistro({ installed: true });
  const busy = new TerminalWslFence({ distro, environments: environments([{ name: 'x', leases: 1 }]) });
  await assert.rejects(busy.remove(), { code: 'TERMINAL_RUNNING' });
  assert.deepEqual(distro.calls, []);
  const fence = new TerminalWslFence({ distro, environments: environments() });
  assert.equal(await fence.available(), true);
  assert.equal((await fence.remove()).installed, false);
  assert.deepEqual(distro.calls, ['verify', 'unregister']);
  assert.equal(await fence.available(), false);
});

test('an outdated distro is reported, refuses terminals, and is updated only on request while nothing runs', async () => {
  const distro = fakeDistro({ installed: true, outdated: ['/opt/envara/envctl'] });
  distro.verify = async () => { if (distro.outdated.length) throw Object.assign(new Error('Linux 隔离环境需要更新，请在新建终端时更新。'), { code: 'WSL_DISTRO_OUTDATED' }); return { version: 2 }; };
  const fence = new TerminalWslFence({ distro, environments: environments() });
  assert.equal((await fence.status()).outdated, true);
  // Never a silent fallback to an unfenced shell: the terminal start fails.
  await assert.rejects(fence.available(), { code: 'WSL_DISTRO_OUTDATED' });
  await assert.rejects(new TerminalWslFence({ distro, environments: environments([{ name: 'x', leases: 1 }]) }).update(), { code: 'TERMINAL_RUNNING' });
  assert.equal((await fence.update()).outdated, false);
  assert.deepEqual(distro.calls, ['update']);
  assert.equal(await fence.available(), true);
  await assert.rejects(new TerminalWslFence({ distro: fakeDistro(), environments: environments() }).update(), { code: 'WSL_DISTRO_MISSING' });
});

test('Claude Code goes into the environment from the official download, and a session carries its profile and privacy', async t => {
  const dir = await (await import('node:fs/promises')).mkdtemp(path.join(os.tmpdir(), 'envara-wsl-claude-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  let installed = null;
  const distro = fakeDistro({ installed: true });
  const piped = [];
  distro.run = async args => ({ code: 0, stdout: Buffer.from(installed ? `claude ${installed}\n` : 'claude none\n'), stderr: Buffer.from('') });
  distro.runWithFile = async (command, file) => { piped.push({ command, body: await readFile(file, 'utf8') }); installed = command[3]; return { code: 0, stdout: 'installed', stderr: '' }; };
  const downloads = [];
  const fence = new TerminalWslFence({ distro, environments: environments(), tempDir: dir,
    downloadClaude: async options => { downloads.push(options); await writeFile(options.destination, 'verified build'); return { version: '2.1.400' }; } });
  assert.deepEqual(await fence.claudeStatus('profile_a'), { installed: false, version: null });
  const progress = [];
  assert.deepEqual(await fence.installClaude({ profileId: 'profile_a', proxyUrl: 'http://u:p@127.0.0.1:1', onProgress: p => progress.push(p.phase) }), { installed: true, version: '2.1.400' });
  assert.deepEqual([downloads[0].platform, downloads[0].arch, downloads[0].proxyUrl], ['linux', 'x64', 'http://u:p@127.0.0.1:1']);
  assert.deepEqual(piped, [{ command: ['/opt/envara/envctl', 'install-claude', wslEnvironmentName('profile_a'), '2.1.400'], body: 'verified build' }]);
  assert.deepEqual(progress, ['installing']);
  // The staged download is gone; an existing installation is reused.
  assert.deepEqual((await (await import('node:fs/promises')).readdir(dir)), []);
  await fence.installClaude({ profileId: 'profile_a', proxyUrl: 'http://u:p@127.0.0.1:1' });
  assert.equal(downloads.length, 1);

  const managed = { running: () => [], close: async () => {}, acquire: async () => ({ name: 'abcdef0123456789', release: async () => {} }) };
  const launcher = new TerminalWslFence({ distro, environments: managed });
  const launch = await launcher.wrap(null, { routePort: 1, endpoint: 'http://127.0.0.1:1', profileId: 'p', cwd: 'C:\\work', timezone: 'UTC', claude: { accountId: 'work', privacy: { mode: 'strict' } } });
  assert.deepEqual(launch.args.slice(-6), ['exec', 'abcdef0123456789', 'UTC', 'C:\\work', 'work', 'strict']);
  await assert.rejects(launcher.wrap(null, { routePort: 1, endpoint: 'http://127.0.0.1:1', profileId: 'p', cwd: 'C:\\work', timezone: 'UTC', claude: { accountId: '../x', privacy: 'standard' } }), { code: 'CLAUDE_ACCOUNT_INVALID' });
});

test('a dropped connection is retried a bounded number of times; an integrity failure never is', async t => {
  const dir = await (await import('node:fs/promises')).mkdtemp(path.join(os.tmpdir(), 'envara-wsl-retry-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const distro = fakeDistro({ installed: true });
  let installed = null;
  distro.run = async () => ({ code: 0, stdout: Buffer.from(installed ? `claude ${installed}\n` : 'claude none\n'), stderr: Buffer.from('') });
  distro.runWithFile = async command => { installed = command[3]; return { code: 0, stdout: '', stderr: '' }; };
  const failing = code => Object.assign(new Error(code), { code });
  let calls = 0;
  const flaky = new TerminalWslFence({ distro, environments: environments(), tempDir: dir, retryDelayMs: 1,
    downloadClaude: async ({ destination }) => { calls++; if (calls < 3) throw failing('CLAUDE_CODE_DOWNLOAD_FAILED'); await writeFile(destination, 'ok'); return { version: '2.1.400' }; } });
  assert.equal((await flaky.installClaude({ profileId: 'p', proxyUrl: 'http://127.0.0.1:1' })).version, '2.1.400');
  assert.equal(calls, 3);

  installed = null; calls = 0;
  const down = new TerminalWslFence({ distro, environments: environments(), tempDir: dir, retryDelayMs: 1,
    downloadClaude: async () => { calls++; throw failing('CLAUDE_CODE_DOWNLOAD_FAILED'); } });
  await assert.rejects(down.installClaude({ profileId: 'p', proxyUrl: 'http://127.0.0.1:1' }), { code: 'CLAUDE_CODE_DOWNLOAD_FAILED' });
  assert.equal(calls, 3);

  calls = 0;
  const tampered = new TerminalWslFence({ distro, environments: environments(), tempDir: dir, retryDelayMs: 1,
    downloadClaude: async () => { calls++; throw failing('CLAUDE_CODE_DOWNLOAD_INTEGRITY_FAILED'); } });
  await assert.rejects(tampered.installClaude({ profileId: 'p', proxyUrl: 'http://127.0.0.1:1' }), { code: 'CLAUDE_CODE_DOWNLOAD_INTEGRITY_FAILED' });
  assert.equal(calls, 1);
  assert.deepEqual(await (await import('node:fs/promises')).readdir(dir), []);
});

test('deleting an environment purges its Linux data, and only that environment\'s', async () => {
  const distro = fakeDistro({ installed: true });
  const fence = new TerminalWslFence({ distro, environments: environments() });
  assert.equal(await fence.purge('profile_a'), true);
  assert.deepEqual(distro.calls, [`/opt/envara/envctl purge ${wslEnvironmentName('profile_a')}`]);
  assert.equal(await new TerminalWslFence({ distro: fakeDistro(), environments: environments() }).purge('profile_a'), false);
  await assert.rejects(new TerminalWslFence({ distro: fakeDistro({ installed: true, purgeCode: 75 }), environments: environments() }).purge('p'), { code: 'TERMINAL_RUNNING' });
  await assert.rejects(new TerminalWslFence({ distro: fakeDistro({ installed: true, purgeCode: 1 }), environments: environments() }).purge('p'), { code: 'WSL_PURGE_FAILED' });
});

test('the controller exposes the three methods without arguments', async () => {
  for (const method of ['linuxEnvironmentStatus', 'setupLinuxEnvironment', 'updateLinuxEnvironment', 'removeLinuxEnvironment']) assert.ok(TERMINAL_METHODS.has(method), method);
  const seen = [];
  const terminal = { linuxEnvironmentStatus: async () => { seen.push('status'); return { supported: false }; },
    setupLinuxEnvironment: async () => { seen.push('setup'); return { installed: true }; }, removeLinuxEnvironment: async () => { seen.push('remove'); return { installed: false }; } };
  const controller = new TerminalController({ terminal, service: {}, pickDirectory: async () => ({ canceled: true }), attachments: {} });
  assert.deepEqual(await controller.dispatch('linuxEnvironmentStatus', {}), { supported: false });
  assert.deepEqual(await controller.dispatch('setupLinuxEnvironment', {}), { installed: true });
  assert.deepEqual(await controller.dispatch('removeLinuxEnvironment', {}), { installed: false });
  await assert.rejects(controller.dispatch('setupLinuxEnvironment', { path: 'C:\\anything' }), { code: 'VALIDATION_ERROR' });
  assert.deepEqual(seen, ['status', 'setup', 'remove']);
});

test('the packaging gate refuses a rootfs that does not match this checkout', async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-wsl-verify-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(path.join(root, 'native', 'wsl-rootfs'), { recursive: true });
  await mkdir(path.join(root, 'build', 'wsl-rootfs'), { recursive: true });
  const sha = text => createHash('sha256').update(text).digest('hex');
  await writeFile(path.join(root, 'native', 'wsl-rootfs', 'envctl'), 'VERSION=2\n');
  await writeFile(path.join(root, 'native', 'wsl-rootfs', 'wsl.conf'), '[interop]\n');
  await writeFile(path.join(root, 'native', 'wsl-rootfs', 'profile-envara.sh'), 'PATH=x\n');
  await writeFile(path.join(root, 'native', 'wsl-rootfs', 'claude-wrapper.sh'), 'exec claude\n');
  await writeFile(path.join(root, 'build', 'wsl-rootfs', WSL_ROOTFS.fileName), 'rootfs');
  const manifest = { schema: WSL_ROOTFS.schema, schemaVersion: WSL_ROOTFS.schemaVersion, rootfs: { sha256: sha('rootfs') },
    debian: { snapshot: WSL_ROOTFS.snapshot, releaseSha256: WSL_ROOTFS.releaseSha256, extraPackages: [...WSL_ROOTFS.packages] },
    envara: { envctl: { version: 2, sha256: sha('VERSION=2\n') }, wslConf: sha('[interop]\n'), profile: sha('PATH=x\n'), claudeWrapper: sha('exec claude\n') } };
  const manifestPath = path.join(root, 'build', 'wsl-rootfs', WSL_ROOTFS.fileName.replace(/\.tar\.gz$/, '.json'));
  await writeFile(manifestPath, JSON.stringify(manifest));
  assert.equal((await verifyWslRootfs({ rootDir: root })).envctlVersion, 2);
  await writeFile(path.join(root, 'native', 'wsl-rootfs', 'envctl'), 'VERSION=3\n');
  await assert.rejects(verifyWslRootfs({ rootDir: root }), /envctl \(rebuild/);
  await writeFile(path.join(root, 'native', 'wsl-rootfs', 'envctl'), 'VERSION=2\n');
  await writeFile(path.join(root, 'build', 'wsl-rootfs', WSL_ROOTFS.fileName), 'altered');
  await assert.rejects(verifyWslRootfs({ rootDir: root }), /rootfs digest/);
  await rm(manifestPath);
  await assert.rejects(verifyWslRootfs({ rootDir: root }), /npm run wsl:rootfs/);
});

let TerminalLinuxEnvironment;
before(async () => {
  const result = await build({ entryPoints: [fileURLToPath(new URL('../src/terminal-linux-environment.jsx', import.meta.url))],
    bundle: true, platform: 'node', format: 'cjs', external: ['react', 'react-dom'], write: false });
  const module = { exports: {} };
  new Function('require', 'module', 'exports', result.outputFiles[0].text)(createRequire(import.meta.url), module, module.exports);
  ({ TerminalLinuxEnvironment } = module.exports);
});
const render = (state, language = 'zh-CN', extra = {}) => renderToStaticMarkup(React.createElement(TerminalLinuxEnvironment,
  { t: (key, values) => translate(key, language, values), state, pending: '', removable: true, onAction: () => {}, onRetry: () => {}, ...extra }));

test('the chooser says plainly where the terminal will run, in every state', () => {
  assert.match(render({ status: 'loading' }), /正在检查 Linux 隔离环境/);
  const ready = { status: 'ready', supported: true, wsl: true, bundled: true };
  assert.match(render({ ...ready, installed: true }), /在隔离的 Linux 环境中运行/);
  assert.match(render({ ...ready, installed: true }), /移除…/);
  assert.doesNotMatch(render({ ...ready, installed: true }, 'zh-CN', { removable: false }), /移除…/);
  const missing = render({ ...ready, installed: false });
  assert.match(missing, /此终端将直接在 Windows 上运行/);
  assert.match(missing, /设置 Linux 隔离环境…/);
  assert.match(render({ ...ready, wsl: false, installed: false }), /wsl --install/);
  assert.match(render({ ...ready, bundled: false, installed: false }), /此版本没有附带 Linux 隔离环境/);
  assert.match(render({ ...ready, installed: false, busy: 'setup' }), /正在导入 Linux 隔离环境/);
  const outdated = render({ ...ready, installed: true, outdated: true });
  assert.match(outdated, /Linux 隔离环境需要更新/);
  assert.match(outdated, /更新…/);
  assert.doesNotMatch(outdated, /在隔离的 Linux 环境中运行/);
  assert.match(render({ ...ready, installed: true, outdated: true, busy: 'update' }), /正在更新 Linux 隔离环境/);
  assert.match(render({ ...ready, installed: true, outdated: true }, 'de'), /muss aktualisiert werden/);
  assert.match(render({ status: 'error', error: '无法读取 Linux 隔离环境的状态。' }), /重试/);
  // Every state reads naturally in another language too.
  assert.match(render({ ...ready, installed: false }, 'en'), /This terminal will run directly on Windows/);
  assert.match(render({ ...ready, installed: true }, 'ja'), /分離された Linux 環境で実行します/);
});
