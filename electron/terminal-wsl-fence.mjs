// Windows terminal network fence: the shell runs inside the environment's
// network and mount namespaces in the Envara WSL distro, as the environment's
// own uid (docs/windows-terminal-fence.md §8). The namespace's only exit is
// Mihomo's TUN to the environment's route over the wsl.exe channel, so tools
// that ignore proxy settings, raw DNS and UDP have no way out. Only the chosen
// Windows folder is visible (drvfs, inside the environment's mount namespace).
import path from 'node:path';
import { ENVCTL, rootArgs } from './wsl-distro.mjs';
import { routeFromProxyUrl } from './wsl-route.mjs';

const codeError = (message, code) => Object.assign(new Error(message), { code });

/** The Windows folder as envctl accepts it: absolute drive path, no control characters. */
export function wslWorkingFolder(cwd) {
  if (typeof cwd !== 'string' || cwd.length > 1024 || !/^[A-Za-z]:\\/.test(cwd) || /[\0-\x1f\x7f]/.test(cwd) || cwd.includes('/')
    || path.win32.normalize(cwd) !== cwd) throw codeError('此工作目录不能在 Envara Linux 环境中打开。', 'TERMINAL_UNSAFE_PATH');
  return cwd;
}

export function wslTimezone(timezone) {
  if (typeof timezone !== 'string' || !/^[A-Za-z0-9_+-]+(?:\/[A-Za-z0-9_+-]+)*$/.test(timezone) || timezone.length > 64)
    throw codeError('环境时区无法用于 Envara Linux 环境。', 'TERMINAL_TIMEZONE_UNAVAILABLE');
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

  /** Same contract as the macOS fence: a launch that only reaches the route.
   *  `release` must run after the shell has exited. */
  async wrap(_hostShell, { routePort, endpoint, profileId, cwd, timezone, onFailure } = {}) {
    if (!routePort || !endpoint) throw codeError('Envara Linux 环境需要本机代理线路。', 'TERMINAL_NETWORK_FENCE_UNAVAILABLE');
    const route = routeFromProxyUrl(endpoint);
    if (route.port !== routePort || !['127.0.0.1', '::1'].includes(route.host)) throw codeError('Envara Linux 环境需要本机代理线路。', 'TERMINAL_NETWORK_FENCE_UNAVAILABLE');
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
