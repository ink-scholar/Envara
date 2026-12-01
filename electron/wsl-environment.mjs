// Envara environments inside the WSL distro. Each running environment is one
// `envctl serve NAME` process: wsl.exe's stdin/stdout carry the channel whose
// only service, "route", reaches that environment's loopback route on Windows.
// Every terminal of the environment holds a lease; the last release closes the
// channel, the agent ends and envctl tears the environment down. If the process
// or the channel ends while leases are held, every holder hears about it: the
// environment has no network left and its terminals must stop.
import { createHash } from 'node:crypto';
import { createWslChannel } from './wsl-channel.mjs';
import { createRouteConnector } from './wsl-route.mjs';
import { ENVCTL } from './wsl-distro.mjs';

const codeError = (message, code) => Object.assign(new Error(message), { code });

/** Stable 16-hex name for an Envara environment id inside the distro. */
export function wslEnvironmentName(profileId) {
  if (typeof profileId !== 'string' || !profileId) throw new TypeError('Invalid environment id.');
  return createHash('sha256').update(`envara-wsl-environment:${profileId}`).digest('hex').slice(0, 16);
}

const routeKey = route => JSON.stringify([route.host, route.port, route.username ?? null, route.password ?? null]);

export class WslEnvironmentManager {
  constructor({ distro, readyTimeoutMs = 90000, stopTimeoutMs = 15000, channel = createWslChannel, connector = createRouteConnector } = {}) {
    if (!distro || typeof distro.spawn !== 'function') throw new TypeError('A WSL distro is required.');
    Object.assign(this, { distro, readyTimeoutMs, stopTimeoutMs, channelImpl: channel, connectorImpl: connector });
    this.environments = new Map();
    this.closed = false;
  }

  /** A lease on the running environment for `profileId`, starting it if needed. */
  async acquire(profileId, route, { onFailure = () => {} } = {}) {
    if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
    const name = wslEnvironmentName(profileId);
    let env = this.environments.get(name);
    if (env?.stopping) { await env.stopped; env = this.environments.get(name); }
    if (env && env.routeKey !== routeKey(route))
      throw codeError('此环境的其他终端仍在使用之前的线路，请先关闭它们。', 'WSL_ENVIRONMENT_ROUTE_CHANGED');
    if (!env) env = this.start(name, route);
    const lease = { name, released: false, active: false, onFailure };
    env.leases.add(lease);
    try { await env.ready; }
    catch (error) { env.leases.delete(lease); throw error; }
    // A failure before this point is the caller's start error, not a later loss.
    if (env.failed) { env.leases.delete(lease); throw env.failed; }
    lease.active = true;
    return { name, release: () => this.release(env, lease) };
  }

  start(name, route) {
    const connect = this.connectorImpl(route);
    const child = this.distro.spawn([ENVCTL, 'serve', name]);
    const env = { name, routeKey: routeKey(route), child, leases: new Set(), stderr: '', failed: null, stopping: false, exited: false };
    this.environments.set(name, env);
    child.stderr.on('data', bytes => { env.stderr = (env.stderr + bytes.toString('utf8')).slice(-2000); });
    child.stdin.on('error', () => {});
    let markReady, markFailed;
    env.ready = new Promise((resolve, reject) => { markReady = resolve; markFailed = reject; });
    env.ready.catch(() => {});
    const timer = setTimeout(() => this.fail(env, codeError('Envara Linux 环境启动超时。', 'WSL_ENVIRONMENT_TIMEOUT')), this.readyTimeoutMs);
    env.fail = error => { clearTimeout(timer); markFailed(error); };
    env.channel = this.channelImpl({ role: 'host', input: child.stdout, output: child.stdin,
      services: { route: connect },
      onReady: () => { clearTimeout(timer); env.isReady = true; markReady(); },
      onClose: error => { if (!env.stopping) this.fail(env, codeError(`Envara Linux 环境的线路已断开${error ? `（${error.message}）` : ''}。`, 'WSL_ENVIRONMENT_LOST')); } });
    env.stopped = new Promise(resolve => child.on('close', code => {
      env.exited = true; env.exitCode = code;
      if (this.environments.get(name) === env) this.environments.delete(name);
      if (!env.stopping) this.fail(env, codeError(`Envara Linux 环境已退出${env.stderr.trim() ? `：${env.stderr.trim().split('\n').pop()}` : ''}。`, 'WSL_ENVIRONMENT_LOST'));
      resolve();
    }));
    child.on('error', error => this.fail(env, codeError(`无法启动 Envara Linux 环境：${error.message}`, 'WSL_UNAVAILABLE')));
    return env;
  }

  fail(env, error) {
    if (env.failed) return;
    env.failed = error;
    env.fail(error);
    for (const lease of env.leases) { if (!lease.active) continue; try { lease.onFailure(error); } catch { /* one holder cannot block the others */ } }
    void this.stop(env);
  }

  async release(env, lease) {
    if (lease.released) return;
    lease.released = true;
    env.leases.delete(lease);
    if (env.leases.size === 0) await this.stop(env);
  }

  /** Closing the channel ends the agent; envctl then removes the environment. */
  async stop(env) {
    if (!env.stopping) {
      env.stopping = true;
      env.channel.close();
      const timer = setTimeout(() => { if (!env.exited) env.child.kill(); }, this.stopTimeoutMs);
      env.stopped.finally(() => clearTimeout(timer));
    }
    await env.stopped;
    if (this.environments.get(env.name) === env) this.environments.delete(env.name);
  }

  running() { return [...this.environments.values()].filter(env => env.isReady && !env.stopping).map(env => ({ name: env.name, leases: env.leases.size })); }

  async close() {
    this.closed = true;
    await Promise.all([...this.environments.values()].map(env => this.stop(env)));
  }
}
