// Windows terminal network fence: the shell runs inside the environment's
// network and mount namespaces in the Envara WSL distro, as the environment's
// own uid (docs/windows-terminal-fence.md §8). The namespace's only exit is
// Mihomo's TUN to the environment's route over the wsl.exe channel, so tools
// that ignore proxy settings, raw DNS and UDP have no way out. Only the chosen
// Windows folder is visible (drvfs, inside the environment's mount namespace).
import { randomUUID } from 'node:crypto';
import { mkdir, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { downloadClaudeNative } from './claude-code-download.mjs';
import { WslBrowserSessions } from './wsl-browser-channel.mjs';
import { ENVCTL, rootArgs } from './wsl-distro.mjs';
import { routeFromProxyUrl } from './wsl-route.mjs';
import { wslEnvironmentName } from './wsl-environment.mjs';

const codeError = (message, code) => Object.assign(new Error(message), { code });

/** The Windows folder as envctl accepts it: absolute drive path, no control characters. */
export function wslWorkingFolder(cwd) {
  if (typeof cwd !== 'string' || cwd.length > 1024 || !/^[A-Za-z]:\\/.test(cwd) || /[\0-\x1f\x7f]/.test(cwd) || cwd.includes('/')
    || path.win32.normalize(cwd) !== cwd) throw codeError('此工作目录不能在 Linux 隔离环境中打开。', 'TERMINAL_UNSAFE_PATH');
  return cwd;
}

export function wslTimezone(timezone) {
  if (typeof timezone !== 'string' || !/^[A-Za-z0-9_+-]+(?:\/[A-Za-z0-9_+-]+)*$/.test(timezone) || timezone.length > 64)
    throw codeError('环境时区无法用于 Linux 隔离环境。', 'TERMINAL_TIMEZONE_UNAVAILABLE');
  return timezone;
}

export function claudeAccount(accountId) {
  if (typeof accountId !== 'string' || !/^[A-Za-z0-9_-]{1,96}$/.test(accountId)) throw codeError('Claude 登录档案无效。', 'CLAUDE_ACCOUNT_INVALID');
  return accountId;
}
export function claudePrivacy(privacy) {
  const mode = typeof privacy === 'string' ? privacy : privacy?.mode ?? 'standard';
  if (!['off', 'standard', 'strict'].includes(mode)) throw codeError('Claude Code 隐私设置无效。', 'CLAUDE_CODE_INVALID_CONFIGURATION');
  return mode;
}

function browserToken(token) {
  if (typeof token !== 'string' || !/^[a-f0-9]{64}$/.test(token)) throw codeError('Claude 浏览器通道不可用，未启动会话。', 'CLAUDE_BROWSER_UNAVAILABLE');
  return token;
}

export class TerminalWslFence {
  constructor({ distro, environments, downloadClaude = downloadClaudeNative, tempDir = os.tmpdir(), downloadAttempts = 3, retryDelayMs = 2000, browserSessions = new WslBrowserSessions() }) {
    if (!distro || !environments) throw new TypeError('TerminalWslFence needs a distro and an environment manager.');
    this.distro = distro; this.environments = environments;
    this.downloadClaude = downloadClaude; this.tempDir = tempDir;
    this.downloadAttempts = downloadAttempts; this.retryDelayMs = retryDelayMs;
    this.browserSessions = browserSessions;
    this.kind = 'wsl';
  }

  /** Whether the Envara distro is installed and matches this app. A distro
   *  that exists but does not match is an error, never a silent fallback. */
  async available() {
    if (this.verified) return true;
    const { installed } = await this.distro.status();
    if (!installed) return false;
    await this.distro.verify();
    this.verified = true;
    return true;
  }

  async close() { await this.environments.close(); }

  /** Read-only: `wsl.exe --list` neither starts WSL nor changes anything. */
  async status() {
    const [bundled, state] = await Promise.all([this.distro.bundled(), this.distro.status()]);
    // Only an installed distro is asked (read-only) whether its Envara files match.
    const outdated = state.installed && bundled ? (await this.distro.outdatedFiles()).length > 0 : false;
    return { supported: true, bundled, wsl: state.wsl, installed: state.installed, outdated, running: this.environments.running().length };
  }

  /** Explicit, user-confirmed update of Envara's own files in the distro. */
  update() {
    return this.exclusive(async () => {
      if (this.environments.running().length) throw codeError('请先关闭所有在 Linux 隔离环境中运行的终端。', 'TERMINAL_RUNNING');
      const state = await this.distro.status();
      if (!state.installed) throw codeError('Linux 隔离环境尚未设置。', 'WSL_DISTRO_MISSING');
      this.verified = false;
      await this.distro.update();
      this.verified = true;
      return this.status();
    });
  }

  /** Explicit, user-confirmed import of the bundled rootfs. */
  setup() {
    return this.exclusive(async () => {
      const state = await this.status();
      if (!state.wsl) throw codeError('这台电脑还没有可用的 WSL 2。', 'WSL_UNAVAILABLE');
      if (!state.installed) {
        if (!state.bundled) throw codeError('此版本没有附带 Linux 隔离环境。', 'WSL_ROOTFS_MISSING');
        await this.distro.import();
      } else await this.distro.verify();
      this.verified = true;
      return this.status();
    });
  }

  /** Unregisters the distro: every environment's Linux home goes with it. */
  remove() {
    return this.exclusive(async () => {
      if (this.environments.running().length) throw codeError('请先关闭所有在 Linux 隔离环境中运行的终端。', 'TERMINAL_RUNNING');
      this.verified = false;
      const state = await this.status();
      if (state.installed) await this.distro.unregister();
      return this.status();
    });
  }

  /** Deletes one environment's data in the distro (its home and sign-ins). */
  purge(profileId) {
    return this.exclusive(async () => {
      if (!(await this.distro.status()).installed) return false;
      const result = await this.distro.run(rootArgs(this.distro.name, [ENVCTL, 'purge', wslEnvironmentName(profileId)]), { timeoutMs: 120000 });
      if (result.code === 75) throw codeError('请先关闭此环境的终端。', 'TERMINAL_RUNNING');
      if (result.code !== 0) throw codeError(`无法删除此环境在 Linux 环境中的数据：${result.stderr.toString('utf8').trim().slice(0, 200)}`, 'WSL_PURGE_FAILED');
      return true;
    });
  }

  /** The environment's own Claude Code installation: { installed, version }. */
  async claudeStatus(profileId) {
    const result = await this.distro.run(rootArgs(this.distro.name, [ENVCTL, 'claude-status', wslEnvironmentName(profileId)]), { timeoutMs: 60000 });
    const match = /^claude (\S+)$/m.exec(result.stdout.toString('utf8'));
    if (result.code !== 0 || !match) throw codeError('无法读取 Claude 安装状态，请重试。', 'CLAUDE_CODE_INSTALLATION_INVALID');
    return match[1] === 'none' ? { installed: false, version: null } : { installed: true, version: match[1] };
  }

  /** Reuses the environment's installation, or downloads the official
   *  linux-x64 build through the environment's own route, checks it against
   *  the release manifest, and installs it as the environment's uid. */
  async installClaude({ profileId, proxyUrl, signal, onProgress }) {
    const current = await this.claudeStatus(profileId);
    if (current.installed) return current;
    // Staged in Envara's own data directory: %TEMP% can be an 8.3 short path.
    await mkdir(this.tempDir, { recursive: true });
    const staged = path.join(this.tempDir, `envara-claude-${randomUUID()}`);
    try {
      // Proxies often drop a TLS handshake. Only that generic network failure
      // is retried, each time from a fresh file; integrity, route and
      // cancellation errors stop at once.
      let version;
      for (let attempt = 1; ; attempt++) {
        try { ({ version } = await this.downloadClaude({ destination: staged, proxyUrl, signal, onProgress, platform: 'linux', arch: 'x64' })); break; }
        catch (error) {
          if (error?.code !== 'CLAUDE_CODE_DOWNLOAD_FAILED' || attempt >= this.downloadAttempts || signal?.aborted) throw error;
          await rm(staged, { force: true });
          await new Promise(resolve => setTimeout(resolve, this.retryDelayMs * attempt));
        }
      }
      if (signal?.aborted) throw codeError('终端启动已取消。', 'TERMINAL_START_CANCELLED');
      onProgress?.({ phase: 'installing', version });
      const result = await this.distro.runWithFile([ENVCTL, 'install-claude', wslEnvironmentName(profileId), version], staged, { timeoutMs: 300000 });
      if (result.code !== 0) {
        console.warn(`Envara Linux environment Claude install failed: ${result.stderr.trim().slice(0, 400)}`);
        throw codeError('无法在 Linux 隔离环境中安装 Claude Code。', 'CLAUDE_CODE_INSTALL_FAILED');
      }
    } finally { await rm(staged, { force: true }); }
    const installed = await this.claudeStatus(profileId);
    if (!installed.installed) throw codeError('无法在 Linux 隔离环境中安装 Claude Code。', 'CLAUDE_CODE_INSTALL_FAILED');
    return installed;
  }

  /** Deletes one login profile's config directory inside the environment. */
  async removeClaudeAccount(profileId, accountId) {
    if (!(await this.distro.status()).installed) return false;
    const result = await this.distro.run(rootArgs(this.distro.name, [ENVCTL, 'claude-account-remove', wslEnvironmentName(profileId), accountId]), { timeoutMs: 60000 });
    if (result.code !== 0) throw codeError('无法删除此登录档案在 Linux 隔离环境中的资料。', 'CLAUDE_ACCOUNT_DELETE_FAILED');
    return true;
  }

  /** Lets one Claude Code session reach its browser broker over the channel. */
  registerBrowser(call) { return this.browserSessions.register(call); }

  exclusive(operation) {
    const run = (this.queue ?? Promise.resolve()).then(operation);
    this.queue = run.catch(() => {});
    return run;
  }

  /** Same contract as the macOS fence: a launch that only reaches the route.
   *  `release` must run after the shell has exited. */
  async wrap(_hostShell, { routePort, endpoint, profileId, cwd, timezone, onFailure, claude = null } = {}) {
    if (!routePort || !endpoint) throw codeError('Linux 隔离环境需要本机代理线路。', 'TERMINAL_NETWORK_FENCE_UNAVAILABLE');
    const route = routeFromProxyUrl(endpoint);
    if (route.port !== routePort || !['127.0.0.1', '::1'].includes(route.host)) throw codeError('Linux 隔离环境需要本机代理线路。', 'TERMINAL_NETWORK_FENCE_UNAVAILABLE');
    const folder = wslWorkingFolder(cwd), zone = wslTimezone(timezone);
    // A Claude Code session: that login profile's config and the privacy mode.
    const session = claude ? [claudeAccount(claude.accountId), claudePrivacy(claude.privacy),
      ...(claude.browserToken ? [browserToken(claude.browserToken)] : [])] : [];
    const lease = await this.environments.acquire(profileId, route, { onFailure });
    return {
      executable: this.distro.executable,
      args: rootArgs(this.distro.name, [ENVCTL, 'exec', lease.name, zone, folder, ...session]),
      environment: { ...this.distro.environment },
      release: lease.release,
      wsl: true,
    };
  }
}
