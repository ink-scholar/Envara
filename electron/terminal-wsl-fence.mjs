// Windows terminal network fence: the shell runs inside the environment's
// network and mount namespaces in the Envara WSL distro, as the environment's
// own uid (docs/windows-terminal-fence.md §8). The namespace's only exit is
// Mihomo's TUN to the environment's route over the wsl.exe channel, so tools
// that ignore proxy settings, raw DNS and UDP have no way out. Only the chosen
// Windows folder is visible (drvfs, inside the environment's mount namespace).
import path from 'node:path';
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

export class TerminalWslFence {
  constructor({ distro, environments }) {
    if (!distro || !environments) throw new TypeError('TerminalWslFence needs a distro and an environment manager.');
    this.distro = distro; this.environments = environments;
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

  exclusive(operation) {
    const run = (this.queue ?? Promise.resolve()).then(operation);
    this.queue = run.catch(() => {});
    return run;
  }

  /** Same contract as the macOS fence: a launch that only reaches the route.
   *  `release` must run after the shell has exited. */
  async wrap(_hostShell, { routePort, endpoint, profileId, cwd, timezone, onFailure } = {}) {
    if (!routePort || !endpoint) throw codeError('Linux 隔离环境需要本机代理线路。', 'TERMINAL_NETWORK_FENCE_UNAVAILABLE');
    const route = routeFromProxyUrl(endpoint);
    if (route.port !== routePort || !['127.0.0.1', '::1'].includes(route.host)) throw codeError('Linux 隔离环境需要本机代理线路。', 'TERMINAL_NETWORK_FENCE_UNAVAILABLE');
    const folder = wslWorkingFolder(cwd), zone = wslTimezone(timezone);
    const lease = await this.environments.acquire(profileId, route, { onFailure });
    return {
      executable: this.distro.executable,
      args: rootArgs(this.distro.name, [ENVCTL, 'exec', lease.name, zone, folder]),
      environment: { ...this.distro.environment },
      release: lease.release,
      wsl: true,
    };
  }
}
