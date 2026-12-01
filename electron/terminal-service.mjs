import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import { createRequire } from 'node:module';
import { createHash, randomUUID } from 'node:crypto';
import { access, chmod, lstat, mkdir, readFile, readdir, realpath, rename, rm, stat, writeFile } from 'node:fs/promises';
import { constants } from 'node:fs';
import { captureTerminalProcess, closeTerminalProcess, quietConsoleListAgent } from './terminal-process.mjs';
import { TerminalNetworkFence } from './terminal-network-fence.mjs';
import { findClaudeExecutable, prepareClaudeSession } from './claude-code-session.mjs';
import { ClaudeKeychainManager, sanitizeClaudeKeychainDiagnostic } from './claude-keychain.mjs';
import { ensureClaudeInstallation, claudeInstallationStatus as inspectClaudeInstallation } from './claude-code-installation.mjs';
import { ClaudeAccountStore, DEFAULT_CLAUDE_ACCOUNT, claudeAccountId as validateClaudeAccountId } from './claude-account-store.mjs';
import { TerminalEntryStore } from './terminal-entry-store.mjs';
import { installedProcessLocales, resolveProcessLanguage } from './workspace-context.mjs';
import { normalizeSshRoute } from './terminal-ssh-route.mjs';
import { TerminalProtocol } from './terminal-protocol.mjs';
import { getTerminalTheme } from '../shared/terminal-theme.mjs';
import { terminalChildEnvironment, terminalShell } from './terminal-launch-config.mjs';
import { currentUid, ownedBy, writableByOthers } from './file-trust.mjs';

const require = createRequire(import.meta.url);
const MAX_SESSIONS = 8;
const MAX_WRITE_BYTES = 64 * 1024;
const MAX_REPLAY_BYTES = 256 * 1024;
// How long output that could begin a secret is held before it is shown anyway.
const SECRET_TAIL_FLUSH_MS = 40;
const MAX_QUEUE_BYTES = 256 * 1024;
const OUTPUT_CHUNK_BYTES = 32 * 1024;
const FALLBACK_EXIT_TIMEOUT_MS = 1000;
const ACCOUNT_DELETIONS_DIRECTORY = 'claude-account-deletions';
const codeError = (message, code = 'TERMINAL_VALIDATION_ERROR') => Object.assign(new Error(message), { code });
// Claude Code sessions depend on the macOS network fence, Keychain profiles and
// the verified macOS download; elsewhere they are refused before any install.
const claudeUnsupported = () => codeError('Claude Code 会话目前仅支持 macOS。', 'CLAUDE_CODE_UNSUPPORTED_PLATFORM');
const storageFailure = error => ['EACCES', 'EPERM', 'EROFS', 'ENOSPC'].includes(error?.code)
  ? codeError('无法写入此环境的独立终端配置，请检查应用数据目录的权限与剩余空间。', 'TERMINAL_STORAGE_UNAVAILABLE') : error;
const validId = value => {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{1,96}$/.test(value)) throw codeError('环境标识无效。');
  return value;
};
const integer = (value, fallback, minimum, maximum) => {
  const selected = value ?? fallback;
  if (!Number.isSafeInteger(selected) || selected < minimum || selected > maximum) throw codeError('终端尺寸超出范围。');
  return selected;
};
const tail = (value, bytes) => {
  const buffer = Buffer.from(value);
  if (buffer.length <= bytes) return value;
  let offset = buffer.length - bytes;
  while (offset < buffer.length && (buffer[offset] & 0xc0) === 0x80) offset++;
  return buffer.subarray(offset).toString('utf8');
};
const publicNetwork = proxy => {
  if (!proxy) return { mode: 'direct', scope: 'proxy-aware-cli', description: '直连；终端不是系统网络沙箱。' };
  const mode = proxy.protocol ?? proxy.type;
  return { mode, scope: 'proxy-aware-cli', description: `${mode.toUpperCase()} 代理，仅支持代理配置的命令行工具生效；本机地址直连。` };
};
const unknownNetwork = () => ({ mode: 'unknown', scope: 'proxy-aware-cli', description: '启动时读取环境的时区和网络设置。' });

function checkedProxy(value) {
  if (!value) return null;
  const protocol = value.protocol ?? value.type;
  if (!['http', 'https', 'socks5'].includes(protocol)) throw codeError('终端暂不支持此代理协议。', 'TERMINAL_UNSUPPORTED_PROXY');
  let host = value.host;
  if (typeof host !== 'string' || !host || host.length > 253 || /[\s/@?#\0]/.test(host)) throw codeError('终端代理主机无效。');
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (host.includes(':') && net.isIP(host) !== 6) throw codeError('终端代理地址无效。');
  if (!Number.isSafeInteger(value.port) || value.port < 1 || value.port > 65535) throw codeError('终端代理端口无效。');
  for (const key of ['username', 'password']) if (value[key] != null && (typeof value[key] !== 'string' || value[key].length > 2048 || /[\0\r\n]/.test(value[key]))) throw codeError('终端代理凭据格式无效。');
  return { protocol, host, port: value.port, username: value.username ?? '', password: value.password ?? '' };
}
// Durable route references contain no runtime listener credentials or endpoint.
function terminalEntryNetwork(context) {
  const proxy = checkedProxy(context?.proxy);
  const proxyId = context?.proxyId ?? context?.managedRoute?.proxyId ?? null;
  if (proxyId != null) validId(proxyId);
  const managed = context?.managedProxy === true || Boolean(context?.managedRoute);
  if (managed && (!proxy || !proxyId)) throw codeError('此终端的网络或浏览器配置已改变，请新建终端确认配置。', 'TERMINAL_ENTRY_CONTEXT_CHANGED');
  return { kind: proxy ? managed ? 'managed' : 'proxy' : 'direct', proxyId: proxy ? proxyId : null };
}
const entryContextChanged = () => codeError('此终端的网络或浏览器配置已改变，请新建终端确认配置。', 'TERMINAL_ENTRY_CONTEXT_CHANGED');
const samePrivateProxy = (first, second) => JSON.stringify(checkedProxy(first)) === JSON.stringify(checkedProxy(second));

function proxyURL(proxy) {
  const host = proxy.host.includes(':') ? `[${proxy.host}]` : proxy.host;
  const value = new URL(`${proxy.protocol}://${host}:${proxy.port}`);
  if (proxy.username || proxy.password) { value.username = proxy.username; value.password = proxy.password; }
  return value.href.replace(/\/$/, '');
}
function safeTimezone(value) {
  if (typeof value !== 'string' || !value || value.length > 128 || value === 'Local') throw codeError('环境时区尚未确认，请先检测出口或设置固定时区。', 'TERMINAL_TIMEZONE_UNAVAILABLE');
  try { new Intl.DateTimeFormat('en', { timeZone: value }); } catch { throw codeError('环境时区无效。', 'TERMINAL_TIMEZONE_UNAVAILABLE'); }
  return value;
}
function defaultPtyFactory(shell, args, options) {
  // Windows workers need a physical package; Unix node-pty maps its helper to
  // app.asar.unpacked itself, so its require must retain the virtual ASAR path.
  const packaged = process.platform === 'win32' && process.versions.electron && import.meta.url.includes('/app.asar/');
  const modulePath = packaged ? path.join(process.resourcesPath, 'app.asar.unpacked/node_modules/node-pty') : 'node-pty';
  const pty = require(modulePath).spawn(shell, args, options);
  if (process.platform === 'win32') quietConsoleListAgent(pty, path.join(path.dirname(require.resolve(modulePath)), 'conpty_console_list_agent.js'));
  return pty;
}
async function privateDirectory(parent, name, { owned = false } = {}) {
  const parentInfo = await lstat(parent);
  if (!parentInfo.isDirectory() || parentInfo.isSymbolicLink() || owned && process.getuid && parentInfo.uid !== process.getuid()
    || await realpath(parent) !== parent) throw codeError('终端配置目录包含不安全的链接。', 'TERMINAL_UNSAFE_PATH');
  const target = path.join(parent, name);
  try { await mkdir(target, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
  const info = await lstat(target);
  if (!info.isDirectory() || info.isSymbolicLink() || owned && process.getuid && info.uid !== process.getuid()
    || await realpath(target) !== target) throw codeError('终端配置目录包含不安全的链接。', 'TERMINAL_UNSAFE_PATH');
  await chmod(target, 0o700);
  return target;
}
async function ownedFile(filename, source, overwrite = false) {
  try {
    const info = await lstat(filename);
    if (info.isSymbolicLink() || !info.isFile()) throw codeError('终端配置文件包含不安全的链接。', 'TERMINAL_UNSAFE_PATH');
    if (!overwrite) { await chmod(filename, 0o600); return; }
  } catch (error) { if (error.code !== 'ENOENT') throw error; }
  const temporary = `${filename}.${randomUUID()}.tmp`;
  try { await writeFile(temporary, source, { mode: 0o600, flag: 'wx' }); await rename(temporary, filename); }
  finally { await rm(temporary, { force: true }); }
}

// A removed account is detached here before its metadata is committed. This
// directory is outside profiles/, so neither scoped nor legacy exports copy it.
// A crash before metadata commit restores the account; after commit only its
// detached data is eligible for cleanup. Never read authentication contents.
async function checkedAccountPath(root, components = []) {
  let target = root;
  for (const component of ['', ...components]) {
    if (component) target = path.join(target, component);
    let info;
    try { info = await lstat(target); }
    catch (error) { if (error.code === 'ENOENT') return null; throw error; }
    if (!info.isDirectory() || info.isSymbolicLink() || writableByOthers(info)
      || !ownedBy(info, currentUid()) || await realpath(target) !== target)
      throw codeError('Claude 登录档案删除目录不安全，未执行删除。', 'CLAUDE_ACCOUNT_UNSAFE_PATH');
  }
  return target;
}

/** Real per-profile PTYs with private tool configuration; this is not an OS sandbox. */
// Seatbelt admits only loopback peers, so a remote HTTP(S) upstream stays unfenced.
function loopbackRoutePort(bridge, endpoint) {
  if (bridge) return bridge.port;
  if (!endpoint) return null;
  try {
    const url = new URL(endpoint);
    return ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname) ? Number(url.port || (url.protocol === 'https:' ? 443 : 80)) : null;
  } catch { return null; }
}

export class TerminalService {
  constructor({ dataDir, onEvent = () => {}, resolveContext, ptyFactory = defaultPtyFactory, processControl = { capture: captureTerminalProcess, close: closeTerminalProcess }, additionalExecutablePaths = [],
    networkFence = process.platform === 'darwin' ? new TerminalNetworkFence() : null,
    /* Links a fenced terminal asks to open come back through this channel and
     * are opened by the app, never by the host's default browser. */
    linkChannel = null, browserBroker = null, sshManager = null, resolveSshContext = resolveContext, claudeExecutableResolver = findClaudeExecutable, claudeInstaller = ensureClaudeInstallation, claudeKeychain = new ClaudeKeychainManager(), availableLocales = null,
    getTheme = () => getTerminalTheme('dark'), diagnostics = null, claudePlatform = process.platform,
    /* Opens a link the user clicked in a terminal, the way the terminal's own
     * programs open links (the environment's chosen browser). */
    openLink = null }) {
    if (!path.isAbsolute(dataDir ?? '') || typeof resolveContext !== 'function') throw codeError('终端数据目录或环境解析器无效。');
    this.dataDir = path.resolve(dataDir);
    this.onEvent = onEvent;
    if (typeof getTheme !== 'function') throw codeError('终端外观配置无效。');
    this.getTheme = getTheme;
    if (openLink != null && typeof openLink !== 'function') throw codeError('终端链接通道无效。');
    this.openLink = openLink;
    this.diagnostics = diagnostics;
    this.resolveContext = resolveContext;
    if (typeof resolveSshContext !== 'function') throw codeError('SSH 网络解析器无效。', 'SSH_ROUTE_INVALID');
    this.resolveSshContext = resolveSshContext;
    this.sshRouteLeases = new Map();
    this.sshRouteEpochs = new Map();
    this.ptyFactory = ptyFactory;
    this.processControl = processControl;
    if (networkFence != null && typeof networkFence.wrap !== 'function') throw codeError('终端网络围栏无效。');
    this.networkFence = networkFence;
    if (!Array.isArray(additionalExecutablePaths) || additionalExecutablePaths.some(value => typeof value !== 'string' || !path.isAbsolute(value) || /[\0\r\n]/.test(value))) throw codeError('可信程序搜索目录无效。');
    this.additionalExecutablePaths = [...additionalExecutablePaths];
    if (linkChannel != null && (typeof linkChannel.environment !== 'function' || typeof linkChannel.executableDirectory !== 'function')) throw codeError('终端链接通道无效。');
    this.linkChannel = linkChannel;
    this.browserBroker = browserBroker;
    if (sshManager != null && ['list', 'prepareIdentity', 'save', 'remove', 'createSession', 'close'].some(method => typeof sshManager[method] !== 'function'))
      throw codeError('SSH 连接服务不可用。', 'TERMINAL_SSH_UNAVAILABLE');
    this.sshManager = sshManager;
    this.claudeExecutableResolver = claudeExecutableResolver;
    this.claudeInstaller = claudeInstaller;
    this.claudePlatform = claudePlatform;
    if (!claudeKeychain || typeof claudeKeychain.prepare !== 'function') throw codeError('Claude 登录凭据存储暂不可用，请检查钥匙串后重试。', 'CLAUDE_KEYCHAIN_UNAVAILABLE');
    this.claudeKeychain = claudeKeychain;
    if (availableLocales !== null && (!Array.isArray(availableLocales) || availableLocales.some(value => typeof value !== 'string'))) throw codeError('终端语言区域列表无效。');
    this.availableLocales = availableLocales && [...availableLocales];
    this.hostHome = os.homedir();
    // Keychain selection belongs to the OS account, even when Envara was
    // launched by a shell with an overridden HOME.
    this.hostKeychainHome = process.platform === 'darwin' ? os.userInfo().homedir : this.hostHome;
    this.settings = new Map();
    this.contexts = new Map();
    this.sessions = new Map();
    this.profileQueues = new Map();
    this.settingsQueue = Promise.resolve();
    this.pendingClaudeStarts = new Map();
    this.deletingClaudeAccounts = new Set();
    // Failure generations catch a core exit while resolveContext is awaiting
    // its probe, before the starting session knows its managed proxy id.
    this.managedProxyFailures = new Map();
    this.closed = false;
    this.ready = this.initialize().catch(error => { throw storageFailure(error); });
  }
  async initialize() {
    this.availableLocales ??= await installedProcessLocales();
    await mkdir(this.dataDir, { recursive: true, mode: 0o700 });
    const canonical = await realpath(this.dataDir);
    this.root = await privateDirectory(canonical, 'terminal');
    this.profilesDir = await privateDirectory(this.root, 'profiles');
    this.settingsFile = path.join(this.root, 'workspace.json');
    this.savedTerminals = new TerminalEntryStore({ root: this.root });
    await this.savedTerminals.ready;
    this.claudeAccounts = new ClaudeAccountStore({ root: this.root });
    await this.claudeAccounts.ready;
    await this.sshManager?.ready;
    await this.recoverClaudeAccountDeletions();
    try {
      const info = await lstat(this.settingsFile);
      if (info.isSymbolicLink() || !info.isFile() || info.size > 1024 * 1024) throw codeError('终端元数据文件无效。', 'TERMINAL_UNSAFE_PATH');
      const document = JSON.parse(await readFile(this.settingsFile, 'utf8'));
      if (document.schema !== 'envara.terminal' || document.version !== 1 || !Array.isArray(document.profiles)) throw codeError('终端元数据版本无效。');
      for (const item of document.profiles) {
        validId(item.id);
        // Link preferences can be saved before the first directory is picked.
        // A missing directory is still refused by create(), not by all startup.
        if (item.cwd != null && (typeof item.cwd !== 'string' || !path.isAbsolute(item.cwd) || item.cwd.includes('\0'))) throw codeError('终端工作目录无效。');
        this.settings.set(item.id, { ...(item.cwd != null ? { cwd: item.cwd } : {}), ...(typeof item.browserProfileId === 'string' && /^[A-Za-z0-9_-]{1,96}$/.test(item.browserProfileId) ? { browserProfileId: item.browserProfileId } : {}) });
      }
      await chmod(this.settingsFile, 0o600);
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
  }
  async saveSettings() {
    await ownedFile(this.settingsFile, JSON.stringify({ schema: 'envara.terminal', version: 1,
      profiles: [...this.settings].map(([id, item]) => ({ id, cwd: item.cwd, ...(item.browserProfileId ? { browserProfileId: item.browserProfileId } : {}) })) }, null, 2), true);
  }
  updateSettings(id, update) {
    const task = this.settingsQueue.then(async () => {
      const previous = this.settings.get(id);
      const next = update(previous);
      if (next === undefined) this.settings.delete(id);
      else this.settings.set(id, next);
      try { await this.saveSettings(); }
      catch (error) {
        if (previous === undefined) this.settings.delete(id);
        else this.settings.set(id, previous);
        throw error;
      }
    });
    this.settingsQueue = task.catch(() => {});
    return task;
  }
  serialized(id, operation) {
    validId(id);
    const task = (this.profileQueues.get(id) ?? Promise.resolve()).then(async () => { await this.ready; return operation(); });
    const settled = task.catch(() => {});
    this.profileQueues.set(id, settled);
    settled.then(() => { if (this.profileQueues.get(id) === settled) this.profileQueues.delete(id); });
    return task;
  }
  active(id, kind = null, accountId = null) { return [...this.sessions.values()].find(session => session.profileId === id && (!kind || session.kind === kind) && (!accountId || session.claudeAccountId === accountId) && ['starting', 'running', 'closing'].includes(session.status)); }
  readSessionSshConnections(session) {
    // Describe this process tree's loaded authority, never the mutable store or
    // another session. Revocation is immediate even when cleanup is pending.
    if (this.closed || session.finished || session.finishing || session.status !== 'running' || !session.networkFence || session.sshRevocation
      || !session.sshPrivateKeyProtection || typeof session.sshBinding?.describe !== 'function')
      return { schema: 'envara.ssh-session', version: 1, status: 'unavailable', available: false, connections: [], expiresAt: null };
    return session.sshBinding.describe();
  }
  metadata(session) {
    let sshAvailable = false;
    if (session.sshConnections) {
      try { const description = this.readSessionSshConnections(session); sshAvailable = description.status === 'ready' && description.available === true; }
      catch { /* A failed authority description cannot advertise SSH access. */ }
    }
    return { sessionId: session.sessionId, profileId: session.profileId, kind: session.kind ?? 'shell', ...(session.browserProfileId ? { browserProfileId: session.browserProfileId, browserName: session.browserName ?? null } : {}), status: session.status, cwd: session.cwd, timezone: session.timezone ?? null, language: session.language ?? null, networkFence: session.networkFence === true, privacy: session.launchContext?.privacy ?? { mode: 'standard' }, geolocation: session.launchContext?.geolocation ?? null, network: session.network ?? unknownNetwork(), columns: session.columns, rows: session.rows, startedAt: session.startedAt, sequence: session.sequence, replay: session.replay,
      ...(session.savedTerminalId ? { savedTerminalId: session.savedTerminalId, savedTerminalName: session.savedTerminalName } : {}),
      ...(session.requestId ? { requestId: session.requestId } : {}),
      ...(session.kind === 'claude-code' ? { claudeAccountId: session.claudeAccountId, claudeAccountName: session.claudeAccountName ?? null, claudeInstallSource: session.claudeInstallSource,
        deviceIdentifierRestrictions: session.deviceIdentifierRestrictions === true } : {}),
      ...(session.claudeInstall ? { claudeInstall: { ...session.claudeInstall } } : {}),
      keychainWarningCode: session.keychainWarningCode ?? null,
      keychainDiagnostic: sanitizeClaudeKeychainDiagnostic(session.keychainDiagnostic),
      ...(session.sshConnections ? { ssh: { privateKeyProtection: session.sshPrivateKeyProtection === true,
        available: sshAvailable,
        connections: session.sshConnections } } : {}),
      ...(session.exitCode != null ? { exitCode: session.exitCode } : {}), ...(session.error ? { error: session.error } : {}),
      ...(session.errorCode ? { errorCode: session.errorCode } : {}), ...(session.cleanupError ? { cleanupError: session.cleanupError } : {}) };
  }
  async listTerminalSshConnections({ id }) {
    await this.ready; validId(id);
    return this.sshManager ? this.sshManager.list({ id }) : { supported: false, connections: [] };
  }
  /** Main-only route capability. Neither the listener nor its identity is exported. */
  async resolveSshRoute({ ownerProfileId, route: input, sessionId, signal } = {}) {
    validId(ownerProfileId); validId(sessionId);
    const route = normalizeSshRoute(input);
    await this.ready;
    const session = this.sessions.get(sessionId);
    const preparation = /^ssh(?:prep|save)_[a-f0-9]{16,64}$/.test(sessionId);
    if (this.closed || signal?.aborted || session && session.profileId !== ownerProfileId || !session && !preparation)
      throw codeError('SSH 所选网络不可用，请重新选择。', 'SSH_ROUTE_UNAVAILABLE');
    // Each saved alias gets a session-scoped lease. A workspace-wide count cap
    // made duplicating a terminal silently lose larger saved connection sets.
    // These are main-only metadata; native transport concurrency stays bounded.
    const key = randomUUID(), epoch = route.kind === 'environment' ? this.sshRouteEpochs.get(route.profileId) ?? 0 : 0;
    const failuresAtStart = new Map(this.managedProxyFailures);
    const lease = { key, ownerProfileId, sessionId, route, proxyId: null, generation: 0, disposed: false };
    // Reserve the dependency before resolving another environment asynchronously.
    this.sshRouteLeases.set(key, lease);
    const dispose = async () => { lease.disposed = true; this.sshRouteLeases.delete(key); };
    const isActive = () => !this.closed && !lease.disposed && !signal?.aborted
      && (!session || !session.startCancelled && !session.finished && !session.finishing && ['starting', 'running'].includes(session.status))
      && (route.kind === 'host' || (this.sshRouteEpochs.get(route.profileId) ?? 0) === epoch)
      && (!lease.proxyId || (this.managedProxyFailures.get(lease.proxyId) ?? 0) === lease.generation);
    lease.isActive = isActive;
    try {
      if (!isActive()) throw codeError('SSH 所选网络已停止，请重新选择。', 'SSH_ROUTE_UNAVAILABLE');
      if (route.kind === 'host') return { route, routeIdentity: 'host', isActive, dispose };
      const context = await this.resolveSshContext(route.profileId);
      if (!isActive() || context?.id !== route.profileId) throw codeError('SSH 所选网络不可用，请重新选择。', 'SSH_ROUTE_UNAVAILABLE');
      const proxy = checkedProxy(context.proxy), proxyId = context.proxyId ?? context.managedRoute?.proxyId;
      if (!proxy || !['http', 'https'].includes(proxy.protocol) || !['127.0.0.1', '::1'].includes(proxy.host)
        || !proxy.username || !proxy.password || typeof proxyId !== 'string')
        throw codeError('SSH 所选环境尚未配置可用的认证代理。', 'SSH_ROUTE_UNCONFIGURED');
      validId(proxyId);
      lease.proxyId = proxyId; lease.generation = failuresAtStart.get(proxyId) ?? 0;
      if (!isActive()) throw codeError('SSH 所选网络在准备期间已停止，请重试。', 'SSH_ROUTE_UNAVAILABLE');
      // Temporary port/auth changes are not configuration changes. Core identity
      // and local mutation epochs bind preparation to the selected saved route.
      const routeIdentity = createHash('sha256').update(JSON.stringify({ route, proxyId, epoch,
        core: context.managedRoute?.routeIdentity ?? null })).digest('hex');
      return { route, proxyUrl: proxyURL(proxy), routeIdentity, isActive, dispose };
    } catch (error) { await dispose(); throw error; }
  }
  activeSshRouteProfileIds() {
    return [...new Set([...this.sshRouteLeases.values()]
      .filter(lease => !lease.disposed && lease.route.kind === 'environment').map(lease => lease.route.profileId))];
  }
  invalidateSshRouteProfiles(ids) {
    const affected = new Set(ids);
    for (const id of affected) this.sshRouteEpochs.set(id, (this.sshRouteEpochs.get(id) ?? 0) + 1);
    const sessions = new Set([...this.sshRouteLeases.values()].filter(lease => lease.route.kind === 'environment' && affected.has(lease.route.profileId))
      .map(lease => this.sessions.get(lease.sessionId)).filter(Boolean));
    return Promise.allSettled([...sessions].map(session => this.revokeSsh(session)));
  }
  async prepareTerminalSshIdentity({ id, host, port, user, keyPath, route, signal }) {
    await this.ready; validId(id);
    if (this.closed || !this.sshManager) throw codeError('SSH 连接服务不可用。', 'TERMINAL_SSH_UNAVAILABLE');
    if (signal?.aborted) throw codeError('SSH 主机准备已取消。', 'SSH_PREPARATION_CANCELLED');
    return this.sshManager.prepareIdentity({ id, host, port, user, keyPath, route: normalizeSshRoute(route, { legacy: true }), ...(signal ? { signal } : {}) });
  }
  async prepareTerminalSshPassword({ id, host, port, user, route, signal }) {
    await this.ready; validId(id);
    if (this.closed || !this.sshManager) throw codeError('SSH 连接服务不可用。', 'TERMINAL_SSH_UNAVAILABLE');
    if (signal?.aborted) throw codeError('SSH 主机准备已取消。', 'SSH_PREPARATION_CANCELLED');
    return this.sshManager.preparePassword({ id, host, port, user, route: normalizeSshRoute(route, { legacy: true }), ...(signal ? { signal } : {}) });
  }
  saveTerminalSshConnection({ id, name, selectionToken, hostKeyConfirmed, password }) {
    validId(id);
    return this.serialized(id, async () => {
      if (this.closed || !this.sshManager) throw codeError('SSH 连接服务不可用。', 'TERMINAL_SSH_UNAVAILABLE');
      if (this.active(id)) throw codeError('请先结束此环境的终端会话，再保存 SSH 连接。', 'TERMINAL_SSH_BUSY');
      if (hostKeyConfirmed !== true) throw codeError('请先核对并确认服务器主机指纹。', 'SSH_HOST_CONFIRMATION_REQUIRED');
      await this.sshManager.save({ id, name, selectionToken, hostKeyConfirmed: true, ...(password !== undefined ? { password } : {}) });
      return this.sshManager.list({ id });
    });
  }
  setTerminalSshPassword({ id, connectionId, password }) {
    validId(id);
    return this.serialized(id, async () => {
      if (this.closed || !this.sshManager) throw codeError('SSH 连接服务不可用。', 'TERMINAL_SSH_UNAVAILABLE');
      if (this.active(id)) throw codeError('请先结束此环境的终端会话，再授权 SSH 密码。', 'TERMINAL_SSH_BUSY');
      await this.sshManager.setPassword({ id, connectionId, password });
      return this.sshManager.list({ id });
    });
  }
  forgetTerminalSshPassword({ id, connectionId }) {
    validId(id);
    return this.serialized(id, async () => {
      if (this.closed || !this.sshManager) throw codeError('SSH 连接服务不可用。', 'TERMINAL_SSH_UNAVAILABLE');
      if (this.active(id)) throw codeError('请先结束此环境的终端会话，再授权 SSH 密码。', 'TERMINAL_SSH_BUSY');
      await this.sshManager.forgetPassword({ id, connectionId });
      return this.sshManager.list({ id });
    });
  }
  removeTerminalSshConnection({ id, connectionId }) {
    validId(id);
    return this.serialized(id, async () => {
      if (this.closed || !this.sshManager) throw codeError('SSH 连接服务不可用。', 'TERMINAL_SSH_UNAVAILABLE');
      if (this.active(id)) throw codeError('请先结束此环境的终端会话，再移除 SSH 连接。', 'TERMINAL_SSH_BUSY');
      await this.sshManager.remove({ id, connectionId });
      return this.sshManager.list({ id });
    });
  }
  async snapshot({ id } = {}) {
    await this.ready;
    if (id != null) validId(id);
    const saved = await this.savedTerminals.list(id);
    const ids = id ? [id] : [...new Set([...this.settings.keys(), ...this.contexts.keys(), ...this.sessions.values(), ...saved].map(value => typeof value === 'string' ? value : value.profileId))];
    const accountLists = new Map(await Promise.all([...new Set(saved.filter(entry => entry.kind === 'claude-code').map(entry => entry.profileId))].map(async profileId => [profileId, await this.claudeAccounts.list(profileId)])));
    return { profiles: ids.map(profileId => {
      const context = this.contexts.get(profileId);
      return { profileId, name: context?.name ?? null, cwd: this.settings.get(profileId)?.cwd ?? null, browserProfileId: this.settings.get(profileId)?.browserProfileId ?? null, timezone: context?.timezone ?? null, timezoneSource: context?.timezoneSource ?? 'unknown', language: context?.language ?? null, network: context?.network ?? unknownNetwork(),
        configDir: context?.configDir ?? null, claudeConfigDir: context?.claudeConfigDir ?? null,
        savedTerminals: saved.filter(entry => entry.profileId === profileId).map(entry => this.savedTerminalMetadata(entry, accountLists.get(profileId))),
        sessions: [...this.sessions.values()].filter(session => session.profileId === profileId).map(session => this.metadata(session)) };
    }) };
  }
  savedTerminalMetadata(entry, accounts = []) {
    const active = [...this.sessions.values()].filter(session => session.savedTerminalId === entry.id && !session.finished && ['starting', 'running', 'closing'].includes(session.status));
    const latest = active.find(session => session.status === 'closing' || session.cleanupError || session.finishing)
      ?? active.find(session => session.status === 'starting') ?? active.at(-1);
    const account = entry.kind === 'claude-code' ? accounts.find(item => item.id === entry.claudeAccountId) : null;
    return { ...entry, sessionId: latest?.sessionId ?? null, status: latest?.status ?? 'saved', activeSessionCount: active.length,
      ...(entry.kind === 'claude-code' ? { claudeAccountName: account?.name ?? null, ...(account ? {} : { unavailableReason: 'CLAUDE_ACCOUNT_NOT_FOUND' }) } : {}) };
  }
  async savedTerminal(id, entryId) {
    validId(id); await this.ready;
    return this.savedTerminals.get(id, entryId);
  }
  async renameSavedTerminal({ id, entryId, name }) {
    validId(id);
    return this.serialized(id, async () => {
      if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
      const entry = await this.savedTerminals.rename(id, entryId, name);
      for (const session of this.sessions.values()) if (session.savedTerminalId === entry.id) session.savedTerminalName = entry.name;
      await this.emitSavedTerminalsChanged(id);
      return this.snapshot({ id });
    });
  }
  async removeSavedTerminal({ id, entryId }) {
    validId(id);
    return this.serialized(id, async () => {
      if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
      const entry = await this.savedTerminals.remove(id, entryId);
      for (const session of this.sessions.values()) if (session.savedTerminalId === entry.id) {
        session.savedTerminalId = null; session.savedTerminalName = null;
      }
      await this.emitSavedTerminalsChanged(id);
      return this.snapshot({ id });
    });
  }
  async setSavedTerminalPinned({ id, entryId, pinned }) {
    validId(id);
    return this.serialized(id, async () => {
      if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
      await this.savedTerminals.setPinned(id, entryId, pinned);
      await this.emitSavedTerminalsChanged(id);
      return this.snapshot({ id });
    });
  }
  async moveSavedTerminal({ id, entryId, direction }) {
    validId(id);
    return this.serialized(id, async () => {
      if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
      await this.savedTerminals.move(id, entryId, direction);
      await this.emitSavedTerminalsChanged(id);
      return this.snapshot({ id });
    });
  }
  async emitSavedTerminalsChanged(id) {
    try { await this.onEvent({ type: 'workspace', profileId: id }); } catch { /* display failure does not undo metadata */ }
  }
  async validateSavedTerminalContext(entry, context) {
    const actual = terminalEntryNetwork(context);
    if (actual.kind !== entry.networkRef.kind || actual.proxyId !== entry.networkRef.proxyId) throw entryContextChanged();
    const browser = entry.kind === 'claude-code' ? entry.profileId : this.linkBrowser(entry.profileId) ?? entry.profileId;
    if (browser !== entry.browserProfileId) throw entryContextChanged();
    if (browser === 'system') {
      if (entry.kind !== 'shell') throw entryContextChanged();
      return;
    }
    if (browser !== entry.profileId) {
      let target; try { target = await this.resolveContext(browser); } catch { throw entryContextChanged(); }
      if (target?.id !== browser) throw entryContextChanged();
      const route = terminalEntryNetwork(target);
      if (route.kind !== actual.kind || route.proxyId !== actual.proxyId || !samePrivateProxy(target.proxy, context.proxy)) throw entryContextChanged();
    }
  }
  async reserveSavedTerminalStart({ id, entryId }) {
    const entry = await this.savedTerminal(id, entryId);
    return entry.kind === 'claude-code' ? this.reserveClaudeAccountStart(id, entry.claudeAccountId) : () => {};
  }
  async reopenSavedTerminal(args) { return this.launchSavedTerminal(args, false); }
  async openSavedTerminalFresh(args) { return this.launchSavedTerminal(args, true); }
  async launchSavedTerminal({ id, entryId, requestId = null }, fresh) {
    validId(id); if (requestId != null) validId(requestId);
    const selected = await this.savedTerminal(id, entryId);
    const releaseAccount = selected.kind === 'claude-code' ? this.reserveClaudeAccountStart(id, selected.claudeAccountId) : null;
    return this.serialized(id, async () => {
      if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
      const entry = await this.savedTerminals.get(id, entryId);
      if ([...this.sessions.values()].some(session => session.profileId === id && !session.finished && (session.status === 'closing' || session.cleanupError || session.finishing)))
        throw codeError('此终端仍在启动或清理，请稍后重试。', 'TERMINAL_ENTRY_BUSY');
      const associated = [...this.sessions.values()].filter(session => session.savedTerminalId === entry.id && !session.finished);
      if (associated.some(session => session.status !== 'running' || session.cleanupError || session.finishing || session.networkFailure))
        throw codeError('此终端仍在启动或清理，请稍后重试。', 'TERMINAL_ENTRY_BUSY');
      const running = associated.at(-1);
      if (running && !fresh) return this.metadata(running);
      const account = entry.kind === 'claude-code' ? await this.claudeAccounts.get(id, entry.claudeAccountId) : null;
      return this.startSession({ id, cwd: entry.cwd, kind: entry.kind, browserProfileId: entry.kind === 'claude-code' ? entry.browserProfileId : null,
        account, requestId, savedEntry: entry });
    }).finally(() => releaseAccount?.());
  }
  /* The browser this environment's links use. It is read when a link arrives,
   * so changing it applies to the next link without a restart. */
  linkBrowser(id) { validId(id); return this.settings.get(id)?.browserProfileId ?? null; }
  reserveClaudeAccountStart(id, accountId = DEFAULT_CLAUDE_ACCOUNT) {
    validId(id); validateClaudeAccountId(accountId);
    const key = `${id}:${accountId}`;
    if (this.deletingClaudeAccounts.has(key)) throw codeError('此 Claude 登录档案正在删除，请稍后重试。', 'CLAUDE_ACCOUNT_DELETE_BUSY');
    this.pendingClaudeStarts.set(key, (this.pendingClaudeStarts.get(key) ?? 0) + 1);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const count = this.pendingClaudeStarts.get(key) - 1;
      if (count) this.pendingClaudeStarts.set(key, count);
      else this.pendingClaudeStarts.delete(key);
    };
  }
  reserveClaudeAccountDuplicateStart(sessionId) {
    const source = this.session(sessionId);
    return source.kind === 'claude-code' ? this.reserveClaudeAccountStart(source.profileId, source.claudeAccountId) : () => {};
  }
  accountInUse(id, accountId) {
    return Boolean(this.pendingClaudeStarts.get(`${id}:${accountId}`)) || [...this.sessions.values()].some(session => session.profileId === id && session.kind === 'claude-code'
      && session.claudeAccountId === accountId && ['starting', 'running', 'closing'].includes(session.status));
  }
  async listClaudeAccounts({ id }) {
    validId(id); await this.ready;
    return { accounts: (await this.claudeAccounts.list(id)).map(account => ({ ...account, inUse: this.accountInUse(id, account.id) })) };
  }
  async claudeInstallationStatus({ id }) {
    validId(id); await this.ready;
    if (this.claudePlatform === 'win32' && this.wslFence()) {
      // Only a set-up, current Linux environment is asked; otherwise nothing is installed there.
      const state = await this.wslFence().status();
      if (!state.installed || state.outdated) return { installed: false };
      return this.wslFence().claudeStatus(id);
    }
    return inspectClaudeInstallation({ home: path.join(this.profilesDir, id, 'home') });
  }
  createClaudeAccount({ id, name }) {
    return this.serialized(id, async () => {
      if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
      return { account: { ...await this.claudeAccounts.create(id, name), inUse: false } };
    });
  }
  renameClaudeAccount({ id, accountId, name }) {
    return this.serialized(id, async () => {
      if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
      validateClaudeAccountId(accountId);
      if (this.accountInUse(id, accountId)) throw codeError('请先关闭使用此登录档案的 Claude 终端，再重命名。', 'CLAUDE_ACCOUNT_IN_USE');
      return { account: { ...await this.claudeAccounts.rename(id, accountId, name), inUse: false } };
    });
  }
  async recoverClaudeAccountDeletion(id, accountId, { allowPending = false } = {}) {
    validId(id); validateClaudeAccountId(accountId);
    if (accountId === DEFAULT_CLAUDE_ACCOUNT) throw codeError('默认登录档案不能删除，可以重命名。', 'CLAUDE_ACCOUNT_DEFAULT');
    const detached = await checkedAccountPath(this.root, [ACCOUNT_DELETIONS_DIRECTORY, id, accountId]);
    if (!detached) return { recovered: false };
    const account = (await this.claudeAccounts.list(id)).find(item => item.id === accountId);
    if (account) {
      const parent = await checkedAccountPath(this.root, ['profiles', id, 'claude-accounts']);
      if (!parent) throw codeError('Claude 登录档案删除恢复未完成，资料仍保留，请重启后重试。', 'CLAUDE_ACCOUNT_DELETE_RECOVERY_REQUIRED');
      const original = path.join(parent, accountId);
      try { await lstat(original); }
      catch (error) {
        if (error.code !== 'ENOENT') throw error;
        await rename(detached, original);
        return { recovered: true };
      }
      // An external writer may have created this path. Preserve both copies.
      throw codeError('Claude 登录档案删除恢复未完成，资料仍保留，请重启后重试。', 'CLAUDE_ACCOUNT_DELETE_RECOVERY_REQUIRED');
    }
    try { await rm(detached, { recursive: true, force: false }); }
    catch {
      if (allowPending) return { recovered: true, deleted: true, cleanupPending: true };
      throw codeError('Claude 登录档案删除恢复未完成，资料仍保留，请重启后重试。', 'CLAUDE_ACCOUNT_DELETE_RECOVERY_REQUIRED');
    }
    return { recovered: true, deleted: true };
  }
  async recoverClaudeAccountDeletions() {
    const root = await checkedAccountPath(this.root, [ACCOUNT_DELETIONS_DIRECTORY]);
    if (!root) return;
    for (const id of await readdir(root)) {
      validId(id);
      const directory = await checkedAccountPath(root, [id]);
      for (const accountId of await readdir(directory)) {
        try { await this.recoverClaudeAccountDeletion(id, accountId); }
        catch (error) {
          if (error.code === 'CLAUDE_ACCOUNT_UNSAFE_PATH') throw error;
          throw codeError('Claude 登录档案删除恢复未完成，资料仍保留，请重启后重试。', 'CLAUDE_ACCOUNT_DELETE_RECOVERY_REQUIRED');
        }
      }
    }
  }
  deleteClaudeAccount({ id, accountId, confirmed = false }) {
    validId(id); validateClaudeAccountId(accountId);
    if (confirmed !== true) throw codeError('请先确认删除此 Claude 登录档案。', 'CLAUDE_ACCOUNT_DELETE_CONFIRMATION_REQUIRED');
    if (accountId === DEFAULT_CLAUDE_ACCOUNT) throw codeError('默认登录档案不能删除，可以重命名。', 'CLAUDE_ACCOUNT_DEFAULT');
    if (this.accountInUse(id, accountId)) throw codeError('请先关闭使用此登录档案的 Claude 终端，再删除。', 'CLAUDE_ACCOUNT_IN_USE');
    const key = `${id}:${accountId}`;
    if (this.deletingClaudeAccounts.has(key)) throw codeError('此 Claude 登录档案正在删除，请稍后重试。', 'CLAUDE_ACCOUNT_DELETE_BUSY');
    this.deletingClaudeAccounts.add(key);
    return this.serialized(id, async () => {
      if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
      if (this.accountInUse(id, accountId)) throw codeError('请先关闭使用此登录档案的 Claude 终端，再删除。', 'CLAUDE_ACCOUNT_IN_USE');
      const recovered = await this.recoverClaudeAccountDeletion(id, accountId, { allowPending: true });
      if (recovered.deleted) {
        const linuxPending = !await this.removeLinuxClaudeAccount(id, accountId);
        return { accountId, deleted: true, cleanupPending: recovered.cleanupPending === true || linuxPending };
      }
      await this.claudeAccounts.get(id, accountId);
      const original = await checkedAccountPath(this.root, ['profiles', id, 'claude-accounts', accountId]);
      let detached;
      if (original) {
        await checkedAccountPath(this.root);
        const root = await privateDirectory(this.root, ACCOUNT_DELETIONS_DIRECTORY, { owned: true });
        const parent = await privateDirectory(root, id, { owned: true });
        detached = path.join(parent, accountId);
        // Validate again immediately before moving only the selected account.
        if (!await checkedAccountPath(this.root, ['profiles', id, 'claude-accounts', accountId]))
          throw codeError('Claude 登录档案删除未完成，原资料已保留，请重试。', 'CLAUDE_ACCOUNT_DELETE_FAILED');
        await rename(original, detached);
      }
      try { await this.claudeAccounts.remove(id, accountId); }
      catch {
        if (detached) {
          try { await this.recoverClaudeAccountDeletion(id, accountId); }
          catch { throw codeError('Claude 登录档案删除恢复未完成，资料仍保留，请重启后重试。', 'CLAUDE_ACCOUNT_DELETE_RECOVERY_REQUIRED'); }
        }
        throw codeError('Claude 登录档案删除未完成，原资料已保留，请重试。', 'CLAUDE_ACCOUNT_DELETE_FAILED');
      }
      // Windows: the profile's config (with its sign-in) also lives in the Linux environment.
      const linuxPending = !await this.removeLinuxClaudeAccount(id, accountId);
      if (detached) {
        try { await this.recoverClaudeAccountDeletion(id, accountId); }
        catch { return { accountId, deleted: true, cleanupPending: true }; }
      }
      return { accountId, deleted: true, cleanupPending: linuxPending };
    }).catch(error => {
      if (/^(CLAUDE_ACCOUNT_|TERMINAL_UNSAFE_PATH$|APP_CLOSING$)/.test(error?.code ?? '')) throw error;
      throw codeError('Claude 登录档案删除未完成，原资料已保留，请重试。', 'CLAUDE_ACCOUNT_DELETE_FAILED');
    }).finally(() => this.deletingClaudeAccounts.delete(key));
  }
  /** True when nothing of the profile is left in the Linux environment (or there is none). */
  async removeLinuxClaudeAccount(id, accountId) {
    if (this.claudePlatform !== 'win32' || !this.wslFence()) return true;
    try { await this.wslFence().removeClaudeAccount(id, accountId); return true; }
    catch (error) { console.warn(`Envara Linux environment: login profile cleanup failed: ${error.message}`); return false; }
  }
  async setLinkBrowser({ id, browserProfileId }) {
    return this.serialized(id, async () => {
      if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
      validId(id);
      if (browserProfileId != null && browserProfileId !== '' && (typeof browserProfileId !== 'string' || !/^[A-Za-z0-9_-]{1,96}$/.test(browserProfileId))) throw codeError('浏览器标识无效。', 'VALIDATION_ERROR');
      await this.updateSettings(id, previous => {
        const next = { ...(previous ?? {}), ...(browserProfileId ? { browserProfileId } : {}) };
        if (!browserProfileId) delete next.browserProfileId;
        return next;
      });
      return this.snapshot({ id });
    });
  }
  /* Which environment a live process belongs to, from its process ancestry. */
  sessionForProcess(chain = []) {
    const pids = new Set(chain.map(Number).filter(Number.isSafeInteger));
    for (const session of this.sessions.values())
      if (['running', 'starting'].includes(session.status) && pids.has(Number(session.identity?.pid ?? session.pty?.pid))) return { profileId: session.profileId, sessionId: session.sessionId };
    return null;
  }
  // A dedicated session keeps its browser choice even if the ordinary terminal
  // preference changes. A refusal never delegates to the host browser.
  boundBrowserLink(sessionId, url) {
    const session = this.session(sessionId);
    if (session.kind !== 'claude-code') return null;
    if (session.status !== 'running' || !session.browserBinding) throw codeError('Claude 浏览器会话已结束。', 'TERMINAL_NOT_RUNNING');
    return session.browserBinding.openLink(url);
  }
  managedProxyId(session) {
    const context = session.launchContext;
    return context?.managedProxy === true || context?.managedRoute ? context.proxyId ?? context.managedRoute?.proxyId ?? null : null;
  }
  markManagedProxyFailure(session) {
    const failure = { code: 'CLAUDE_NETWORK_ROUTE_LOST', message: '所选网络的代理内核已停止，Claude Code 会话已中止。请检查网络后新建会话。' };
    session.networkFailure ??= failure;
    session.error ??= failure.message;
    session.errorCode ??= failure.code;
    session.startCancelled = true;
    session.abortController?.abort();
    session.status = 'closing';
    session.network = { ...(session.network ?? unknownNetwork()), available: false, errorCode: failure.code };
    this.emit(session, 'status', { status: 'closing', error: session.error, errorCode: session.errorCode });
    // Revoke synchronously before waiting for process cleanup. The broker's
    // dispose() removes authority before its first filesystem await.
    if (session.browserBinding && !session.browserRevocation) {
      try { session.browserRevocation = Promise.resolve(session.browserBinding.dispose()); }
      catch (error) { session.browserRevocation = Promise.reject(error); }
      session.browserRevocation.catch(() => {});
    }
    this.revokeSsh(session);
  }
  /** A link the user clicked in this session's output: web links only, no credentials. */
  async openSessionLink({ sessionId, url }) {
    const session = this.session(sessionId);
    if (session.status !== 'running' || session.finished) throw codeError('只能打开运行中终端里的链接。', 'TERMINAL_NOT_RUNNING');
    let target;
    try { target = typeof url === 'string' && url.length <= 8192 ? new URL(url) : null; } catch { target = null; }
    if (!target || !['http:', 'https:'].includes(target.protocol) || target.username || target.password) throw codeError('只能打开网页链接。', 'LINK_INVALID');
    if (!this.openLink) throw codeError('终端链接暂时无法打开，请复制链接。', 'TERMINAL_LINK_UNAVAILABLE');
    return this.openLink({ profileId: session.profileId, url: target.href });
  }
  /** The WSL environment lost its route or ended: its terminals have no network left. */
  markWslFailure(session, error) {
    if (session.finished) return;
    // A fixed, translatable message; what went wrong goes to the log.
    if (error) console.warn(`Envara Linux environment lost (${error.code ?? 'unknown'}): ${error.message}${error.detail ? ` -- ${error.detail}` : ''}`);
    const failure = { code: 'TERMINAL_WSL_ENVIRONMENT_LOST', message: 'Linux 隔离环境已停止，终端已关闭。' };
    session.networkFailure ??= failure;
    session.error ??= failure.message;
    session.errorCode ??= failure.code;
    session.startCancelled = true;
    session.status = 'closing';
    session.network = { ...(session.network ?? unknownNetwork()), available: false, errorCode: failure.code };
    this.emit(session, 'status', { status: 'closing', error: session.error, errorCode: session.errorCode });
  }
  revokeSsh(session) {
    if (!session.sshBinding || session.sshRevocation) return session.sshRevocation;
    try { session.sshRevocation = Promise.resolve(session.sshBinding.dispose()); }
    catch (error) { session.sshRevocation = Promise.reject(error); }
    session.sshRevocation.catch(() => {});
    return session.sshRevocation;
  }
  /** Called by the owned proxy core's failed event; never repairs/restarts it.
   * Ordinary terminals and sessions using other nodes keep their lifecycle. */
  invalidateManagedProxy(proxyId) {
    if (typeof proxyId !== 'string' || !proxyId) return Promise.resolve([]);
    this.managedProxyFailures.set(proxyId, (this.managedProxyFailures.get(proxyId) ?? 0) + 1);
    // Ordinary shells keep their existing lifecycle, but a lost route must
    // revoke their SSH signing capability just as it does for Claude sessions.
    const sshRevocations = [...this.sessions.values()].filter(session => !session.finished && session.sshBinding
      && (this.managedProxyId(session) === proxyId || [...this.sshRouteLeases.values()]
        .some(lease => lease.sessionId === session.sessionId && lease.proxyId === proxyId))).map(session => this.revokeSsh(session));
    const affected = [...this.sessions.values()].filter(session => session.kind === 'claude-code' && !session.finished
      && ['starting', 'running'].includes(session.status) && this.managedProxyId(session) === proxyId);
    for (const session of affected) this.markManagedProxyFailure(session);
    return Promise.allSettled([...sshRevocations, ...affected.map(session => this.close({ sessionId: session.sessionId }))]);
  }
  async setDirectory({ id, path: selectedPath }) {
    return this.serialized(id, async () => {
      if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
      if (this.active(id)) throw codeError('请先关闭此环境的终端，再切换工作目录。', 'TERMINAL_RUNNING');
      await this.rememberDirectory(id, selectedPath);
      return this.snapshot({ id });
    });
  }
  /* The directory new terminals of this environment start in. Sessions that
   * already run keep their own; only the next new one uses this. */
  async rememberDirectory(id, selectedPath) {
    if (typeof selectedPath !== 'string' || !path.isAbsolute(selectedPath) || selectedPath.includes('\0') || selectedPath.length > 8192) throw codeError('请选择有效的绝对工作目录。');
    const cwd = await realpath(selectedPath);
    if (!(await stat(cwd)).isDirectory()) throw codeError('终端工作目录必须是文件夹。');
    await access(cwd, constants.R_OK | constants.X_OK);
    await this.updateSettings(id, previous => ({ ...(previous ?? {}), cwd }));
    // Internal application launches also use this picker, without a renderer
    // operation reply. Views reread the saved workspace through their snapshot.
    try { Promise.resolve(this.onEvent({ type: 'workspace', profileId: id })).catch(() => {}); } catch {}
    return cwd;
  }
  async directories(id, accountId = DEFAULT_CLAUDE_ACCOUNT) {
    const root = await privateDirectory(this.profilesDir, validId(id));
    const home = await privateDirectory(root, 'home');
    const config = await privateDirectory(home, '.config');
    const cache = await privateDirectory(home, '.cache');
    const local = await privateDirectory(home, '.local');
    const data = await privateDirectory(local, 'share');
    const state = await privateDirectory(local, 'state');
    // The default is the original directory. Named accounts never copy or
    // inspect its authentication state; the official CLI owns those files.
    const legacyClaude = await privateDirectory(root, 'claude');
    let claude = legacyClaude;
    if (accountId !== DEFAULT_CLAUDE_ACCOUNT) {
      validateClaudeAccountId(accountId);
      await this.claudeAccounts.get(id, accountId);
      claude = await privateDirectory(await privateDirectory(root, 'claude-accounts'), accountId);
    }
    // Anthropic profiles use a separate directory contract from CLAUDE_CONFIG_DIR.
    // Keep both within the selected account; never adopt the old shared HOME data.
    const anthropic = await privateDirectory(claude, 'anthropic', { owned: true });
    const temp = await privateDirectory(root, 'tmp');
    const history = path.join(home, '.envara_history');
    const zshEnv = '# Envara: environment-local initialization; do not load host shell files.\nunsetopt GLOBAL_RCS\n';
    const zshRC = '# Envara: private interactive shell defaults.\nunsetopt GLOBAL_RCS\nHISTFILE="$HOME/.envara_history"\nHISTSIZE=1000\nSAVEHIST=1000\nsetopt APPEND_HISTORY INC_APPEND_HISTORY HIST_IGNORE_SPACE\nPROMPT=\'envara %~ %# \'\n';
    const bashRC = '# Envara: private interactive shell defaults.\nHISTFILE="$HOME/.envara_history"\nHISTSIZE=1000\nHISTFILESIZE=1000\nshopt -s histappend\nPROMPT_COMMAND=\'history -a\'\nPS1=\'envara \\w \\$ \'\n';
    for (const [file, source] of [[history, ''], [path.join(home, '.gitconfig'), '# Envara environment-local Git configuration\n'], [path.join(home, '.npmrc'), ''], [path.join(home, '.zshenv'), zshEnv], [path.join(home, '.zshrc'), zshRC], [path.join(home, '.bashrc'), bashRC]]) await ownedFile(file, source);
    return { root, home, config, cache, data, state, claude, anthropic, temp, history };
  }
  languageFor(locale) { return resolveProcessLanguage(locale, this.availableLocales ?? ['C']); }
  childEnvironment(directories, timezone, proxyEndpoint, privacy = { mode: 'standard' }, linkShim = null, locale = null) {
    return terminalChildEnvironment({ directories, timezone, proxyEndpoint, privacy, linkShim, language: this.languageFor(locale),
      hostHome: this.hostHome, additionalExecutablePaths: this.additionalExecutablePaths, platform: process.platform, hostEnvironment: process.env });
  }
  shell(environment) { return terminalShell(environment, { platform: process.platform, hostEnvironment: process.env }); }
  async create({ id, columns, rows, fresh = false, directory = null, kind = 'shell', browserProfileId = null, claudeAccountId: accountId = null, claudeInstallSource, requestId = null }) {
    if (!['shell', 'claude-code'].includes(kind)) throw codeError('终端会话类型无效。');
    if (kind === 'claude-code' && !this.claudeSupported()) throw claudeUnsupported();
    if (kind === 'claude-code' && (browserProfileId !== id || browserProfileId === 'system')) throw codeError('Claude Code 必须使用创建终端时选定的境舱浏览器。', 'CLAUDE_BROWSER_REQUIRED');
    if (requestId != null) validId(requestId);
    if (kind !== 'claude-code' && accountId != null) throw codeError('普通终端不能选择 Claude 登录档案。', 'CLAUDE_ACCOUNT_INVALID');
    if (kind !== 'claude-code' && claudeInstallSource !== undefined) throw codeError('普通终端不能选择 Claude 安装来源。', 'CLAUDE_CODE_INSTALL_SOURCE_INVALID');
    const installSource = kind === 'claude-code' ? claudeInstallSource === undefined ? 'download' : claudeInstallSource : null;
    if (kind === 'claude-code' && !['download', 'local'].includes(installSource)) throw codeError('Claude 安装来源无效，请重新选择。', 'CLAUDE_CODE_INSTALL_SOURCE_INVALID');
    const releaseAccount = kind === 'claude-code' ? this.reserveClaudeAccountStart(id, accountId ?? DEFAULT_CLAUDE_ACCOUNT) : null;
    return this.serialized(id, async () => {
      if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
      const account = kind === 'claude-code' ? await this.claudeAccounts.get(id, accountId ?? DEFAULT_CLAUDE_ACCOUNT) : null;
      if (!fresh) {
        const existing = this.active(id, kind, account?.id);
        if (existing) return this.metadata(existing);
      }
      const cwd = directory != null ? await this.rememberDirectory(id, directory) : this.settings.get(id)?.cwd;
      if (!cwd) throw codeError('请先选择终端工作目录。', 'TERMINAL_DIRECTORY_REQUIRED');
      return this.startSession({ id, cwd, columns, rows, kind, browserProfileId, account, requestId, claudeInstallSource: installSource });
    }).finally(() => releaseAccount?.());
  }
  async duplicate({ sessionId, columns, rows }) {
    const source = this.session(sessionId);
    const releaseAccount = source.kind === 'claude-code' ? this.reserveClaudeAccountStart(source.profileId, source.claudeAccountId) : null;
    return this.serialized(source.profileId, async () => {
      if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
      this.requireDuplicable(source);
      // Credentials stay in native memory. A duplicate uses the source launch
      // context, never a fresh resolver or any interactive command/output state.
      const context = { ...source.launchContext, proxy: source.launchContext.proxy && { ...source.launchContext.proxy } };
      const account = source.kind === 'claude-code' ? await this.claudeAccounts.get(source.profileId, source.claudeAccountId) : null;
      return this.startSession({ id: source.profileId, cwd: source.cwd, columns: columns ?? source.columns, rows: rows ?? source.rows, context, source, kind: source.kind, browserProfileId: source.browserProfileId, account, claudeInstallSource: source.claudeInstallSource });
    }).finally(() => releaseAccount?.());
  }
  requireDuplicable(session) {
    if (session.status !== 'running' || session.finished || session.finishing || session.cleanupError || session.networkFailure || session.sshRevocation || !session.launchContext ||
        [...this.sessions.values()].some(other => other.profileId === session.profileId && !other.finished && (other.status === 'closing' || other.cleanupError || other.finishing))) throw codeError('只能复制仍在运行的终端。', 'TERMINAL_NOT_RUNNING');
  }
  assertStarting(session) {
    if (session.networkFailure) throw codeError(session.networkFailure.message, session.networkFailure.code);
    if (this.closed || session.startCancelled || session.status !== 'starting' || session.finished) throw codeError('终端启动已取消。', 'TERMINAL_START_CANCELLED');
  }
  async retainLaunchCleanup(session, field, resource) {
    // An async resource can arrive after Close finished an empty cleanup. Wait
    // for that cleanup before retaining the new authority for the normal retry
    // path; a failed disposal must never disappear in a local catch handler.
    await session.finishing?.catch(() => {});
    await session.cleanupPromise?.catch(() => {});
    session[field] = resource;
    session.cleanupPromise = null; session.finishing = null; session.finished = false; session.status = 'closing';
  }
  installProgress(session, progress) {
    if (session.status !== 'starting' || session.startCancelled || session.finished || this.closed
      || !['metadata', 'downloading', 'verifying', 'installing'].includes(progress?.phase)) return;
    const safe = { phase: progress.phase };
    for (const key of ['receivedBytes', 'totalBytes']) if (Number.isSafeInteger(progress[key]) && progress[key] >= 0) safe[key] = progress[key];
    if (typeof progress.version === 'string' && /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(progress.version) && progress.version.length <= 80) safe.version = progress.version;
    session.claudeInstall = safe;
    this.emit(session, 'status', { status: 'starting', claudeInstall: safe });
  }
  async prepareSessionKeychain(session, home, { required = true } = {}) {
    // Both terminal kinds share this HOME. Prepare its selection on explicit
    // startup, and recheck it before each manual dedicated Claude invocation.
    // All native work stays in the main process, outside the shell's Seatbelt.
    const previous = session.keychainPreparation ?? Promise.resolve();
    const pending = previous.catch(() => {}).then(async () => {
      if (this.closed || session.finished || session.finishing || session.startCancelled
        || !['starting', 'running'].includes(session.status) || this.sessions.get(session.sessionId) !== session)
        throw codeError('终端已停止。', 'TERMINAL_NOT_RUNNING');
      try {
        const result = await this.claudeKeychain.prepare({ home, hostHome: this.hostKeychainHome });
        if (!['ready', 'not-required'].includes(result?.status))
          throw codeError('终端登录凭据存储暂不可用，请检查钥匙串后重试。', 'CLAUDE_KEYCHAIN_UNAVAILABLE');
        session.keychainWarningCode = null;
        session.keychainDiagnostic = null;
        for (const other of this.sessions.values()) {
          if (other.profileId === session.profileId && other.kind !== 'claude-code'
            && other.status === 'running' && !other.finished && other.keychainWarningCode) {
            other.keychainWarningCode = null;
            other.keychainDiagnostic = null;
            this.emit(other, 'status', { status: 'running', keychainWarningCode: null });
          }
        }
        return result;
      } catch (error) {
        session.keychainDiagnostic = sanitizeClaudeKeychainDiagnostic(error?.keychainDiagnostic);
        if (error?.keychainPreparationIncomplete && typeof error.cleanupError === 'string')
          session.keychainPreparationIssue = error.cleanupError;
        // An unavailable account store must not prevent a basic shell from
        // opening. Only known, clean refusals are optional; uncertain native
        // work and unsafe paths remain failures for every terminal kind.
        if (!required && !error?.keychainPreparationIncomplete && !error?.cleanupError
          && ['CLAUDE_KEYCHAIN_LOCKED', 'CLAUDE_KEYCHAIN_MISSING'].includes(error?.code)) {
          session.keychainWarningCode = error.code;
          return { status: 'unavailable', changed: false };
        }
        throw error;
      }
    });
    session.keychainPreparation = pending;
    try { return await pending; }
    finally { if (session.keychainPreparation === pending) session.keychainPreparation = null; }
  }
  async prepareClaudeCredentials(session, home) {
    const assertActive = () => {
      if (this.closed || this.sessions.get(session.sessionId) !== session || session.kind !== 'claude-code'
        || session.status !== 'running' || session.finished || session.finishing || session.startCancelled
        || session.abortController.signal.aborted || session.networkFailure || !session.networkFence || !session.browserBinding)
        throw codeError('Claude 会话已停止或网络已改变，请新建终端。', 'CLAUDE_BROWSER_SESSION_ENDED');
    };
    assertActive();
    if (session.keychainPreparationIssue)
      throw Object.assign(codeError('Claude 钥匙串准备的收尾检查未通过。请保留现有资料并联系维护者处理。', 'CLAUDE_KEYCHAIN_CLEANUP_FAILED'), {
        keychainDiagnostic: sanitizeClaudeKeychainDiagnostic(session.keychainDiagnostic),
      });
    let result;
    try { result = await this.prepareSessionKeychain(session, home); }
    catch (error) {
      if (session.keychainPreparationIssue) {
        session.error ??= this.redact(session, error.message, true);
        session.errorCode ??= error.code;
        session.cleanupError = session.keychainPreparationIssue;
      }
      this.emit(session, 'status', { status: session.status, ...(session.error ? { error: session.error } : {}),
        ...(session.errorCode ? { errorCode: session.errorCode } : {}), ...(session.cleanupError ? { cleanupError: session.cleanupError } : {}) });
      throw error;
    }
    assertActive();
    this.emit(session, 'status', { status: session.status });
    return result;
  }
  async startSession({ id, cwd, columns, rows, context: copiedContext, source, kind = 'shell', browserProfileId = null, account = null, requestId = null, claudeInstallSource = 'download', savedEntry = null }) {
    if (kind === 'claude-code' && !this.claudeSupported()) throw claudeUnsupported();
    if ([...this.sessions.values()].filter(session => ['starting', 'running', 'closing'].includes(session.status)).length >= MAX_SESSIONS) throw codeError('最多同时打开 8 个终端会话。', 'TERMINAL_LIMIT');
    const session = { sessionId: `term_${randomUUID().replaceAll('-', '')}`, profileId: id, kind, requestId, claudeAccountId: account?.id ?? null, claudeAccountName: account?.name ?? null, claudeInstallSource: kind === 'claude-code' ? claudeInstallSource : null, abortController: new AbortController(), browserProfileId: kind === 'claude-code' ? browserProfileId : null, status: 'starting', cwd, columns: integer(columns, 100, 20, 400), rows: integer(rows, 30, 5, 150), startedAt: new Date().toISOString(), sequence: 0, replay: '', events: [], queuedBytes: 0, secretTail: '', secrets: [], disposables: [], finished: false, pumping: false };
    if (savedEntry) { session.savedTerminalId = savedEntry.id; session.savedTerminalName = savedEntry.name; }
    else if (source?.savedTerminalId) { session.savedTerminalId = source.savedTerminalId; session.savedTerminalName = source.savedTerminalName; }
    const proxyFailuresAtStart = new Map(this.managedProxyFailures);
    // Reserve before the first asynchronous check so parallel profiles and
    // duplicates cannot race past the global session limit.
    this.sessions.set(session.sessionId, session);
    this.emit(session, 'status', { status: 'starting' });
    try {
      try {
        const canonical = await realpath(cwd);
        this.assertStarting(session);
        const directory = await stat(cwd);
        if (canonical !== cwd || !directory.isDirectory()) throw codeError('工作目录已改变，请重新选择。', 'TERMINAL_UNSAFE_PATH');
        if (savedEntry) await access(cwd, constants.R_OK | constants.X_OK);
      } catch (error) {
        if (savedEntry && !session.startCancelled && !this.closed) throw codeError('此终端的工作目录已改变，请重新选择。', 'TERMINAL_ENTRY_DIRECTORY_UNAVAILABLE');
        throw error;
      }
      this.assertStarting(session);
      const context = copiedContext ?? await this.resolveContext(id);
      this.assertStarting(session);
      if (!context || context.id !== id) throw codeError('未找到此环境的终端配置。', 'TERMINAL_PROFILE_NOT_FOUND');
      if (savedEntry) await this.validateSavedTerminalContext(savedEntry, context);
      this.assertStarting(session);
      const timezone = safeTimezone(context.timezone);
      session.language = this.languageFor(context.locale);
      const proxy = checkedProxy(context.proxy);
      session.launchContext = { ...structuredClone(context), id, name: typeof context.name === 'string' ? context.name.slice(0, 100) : null, timezone, timezoneSource: typeof context.timezoneSource === 'string' ? context.timezoneSource.slice(0, 64) : 'unknown', proxy, privacy: context.privacy ?? { mode: 'standard' }, geolocation: context.geolocation ?? null, networkEgress: context.network ?? context.networkEgress ?? null };
      const managedProxyId = this.managedProxyId(session);
      if (kind === 'claude-code' && managedProxyId && (this.managedProxyFailures.get(managedProxyId) ?? 0) !== (proxyFailuresAtStart.get(managedProxyId) ?? 0)) {
        this.markManagedProxyFailure(session); this.assertStarting(session);
      }
      const directories = await this.directories(id, account?.id ?? DEFAULT_CLAUDE_ACCOUNT);
      this.assertStarting(session);
      let endpoint;
      if (proxy?.protocol === 'socks5') {
        const { createTerminalProxyBridge } = await import('./terminal-proxy-bridge.mjs');
        this.assertStarting(session);
        const bridge = await createTerminalProxyBridge(proxy);
        try { this.assertStarting(session); }
        catch (error) { await bridge.close(); throw error; }
        session.bridge = bridge;
        endpoint = session.bridge.url;
      } else if (proxy) endpoint = proxyURL(proxy);
      if (endpoint) {
        const parsed = new URL(endpoint);
        session.secrets = [...new Set([endpoint, proxy && proxyURL(proxy), proxy?.password, proxy?.password && encodeURIComponent(proxy.password), parsed.password && decodeURIComponent(parsed.password), parsed.username && Buffer.from(`${decodeURIComponent(parsed.username)}:${decodeURIComponent(parsed.password)}`).toString('base64')].filter(value => typeof value === 'string' && value.length >= 4))].sort((a, b) => b.length - a.length);
      }
      session.timezone = timezone; session.network = { ...publicNetwork(proxy), ...(typeof context.proxyName === 'string' && context.proxyName ? { routeName: context.proxyName.slice(0, 100) } : {}), ...(session.launchContext.networkEgress?.ok ? { egress: session.launchContext.networkEgress } : {}) };
      this.contexts.set(id, { name: session.launchContext.name, timezone, timezoneSource: session.launchContext.timezoneSource, language: session.language, network: session.network, configDir: directories.config, claudeConfigDir: directories.claude });
      if (source) this.requireDuplicable(source);
      /* The environment's links leave through its own designated browser; the
       * shim reports them over the app's channel instead of the host opener. */
      let linkShim = null;
      if (this.linkChannel) {
        try { linkShim = { directory: await this.linkChannel.executableDirectory(id), ...this.linkChannel.environment(id) }; }
        catch (error) { this.assertStarting(session); throw codeError(`终端链接通道不可用，未启动终端：${error.message}`, 'TERMINAL_LINK_CHANNEL_UNAVAILABLE'); }
      }
      const routePort = loopbackRoutePort(session.bridge, endpoint);
      const sshConfiguration = await this.listTerminalSshConnections({ id });
      this.assertStarting(session);
      if (sshConfiguration.connections?.length && (!routePort || !this.networkFence || !sshConfiguration.supported))
        throw codeError('SSH 连接需要支持网络围栏的认证代理线路。', 'TERMINAL_SSH_ROUTE_REQUIRED');
      if (this.sshManager && sshConfiguration.supported && routePort && this.networkFence) {
        const binding = await this.sshManager.createSession({ profileId: id, sessionId: session.sessionId, directories, proxyUrl: endpoint });
        try { this.assertStarting(session); }
        catch (error) { await this.retainLaunchCleanup(session, 'sshBinding', binding); throw error; }
        session.sshBinding = binding;
        if ([...this.sshRouteLeases.values()].some(lease => lease.sessionId === session.sessionId && !lease.isActive()))
          throw codeError('SSH 所选网络在启动期间已停止，请检查后新建终端。', 'TERMINAL_SSH_ROUTE_LOST');
        const loadedConnections = typeof binding.describe === 'function' ? binding.describe().connections : sshConfiguration.connections;
        session.sshConnections = (loadedConnections ?? []).map(({ id: connectionId, alias, name }) => ({ id: connectionId, alias, name }));
        if (managedProxyId && (this.managedProxyFailures.get(managedProxyId) ?? 0) !== (proxyFailuresAtStart.get(managedProxyId) ?? 0))
          throw codeError('SSH 所选网络已停止，请检查线路后新建终端。', 'TERMINAL_SSH_ROUTE_LOST');
      }
      const withSsh = environment => ({ ...environment, ...session.sshBinding?.environment,
        PATH: [session.sshBinding?.binDirectory, environment.PATH].filter(Boolean).join(path.delimiter) });
      // Windows: Claude Code runs inside the environment's Linux namespace,
      // installed there and signed in there; none of the macOS host pieces apply.
      const wslClaude = kind === 'claude-code' && this.claudePlatform === 'win32';
      if (kind === 'claude-code') {
        if (!proxy || !loopbackRoutePort(session.bridge, endpoint) || !this.networkFence) throw codeError('Claude Code 专用会话需要支持网络围栏的代理线路。', 'CLAUDE_NETWORK_FENCE_REQUIRED');
        if (wslClaude) {
          if (session.claudeInstallSource !== 'download') throw codeError('Linux 隔离环境中的 Claude Code 只能经网络下载官方版本。', 'CLAUDE_CODE_INSTALL_SOURCE_INVALID');
          if (!this.wslFence() || !await this.wslFence().available()) throw codeError('Claude Code 会话需要先设置 Linux 隔离环境。', 'CLAUDE_LINUX_ENVIRONMENT_REQUIRED');
          this.assertStarting(session);
          if (!this.browserBroker) throw codeError('Claude 浏览器通道不可用，未启动会话。', 'CLAUDE_BROWSER_UNAVAILABLE');
        } else if (!this.browserBroker || !linkShim) throw codeError('Claude 浏览器通道不可用，未启动会话。', 'CLAUDE_BROWSER_UNAVAILABLE');
      }
      await this.prepareSessionKeychain(session, directories.home, { required: kind === 'claude-code' && !wslClaude });
      this.assertStarting(session);
      let claudeLaunch = null;
      let wslBrowserToken = null;
      if (wslClaude) {
        await this.wslFence().installClaude({ profileId: id, proxyUrl: endpoint, signal: session.abortController.signal,
          onProgress: progress => this.installProgress(session, progress) });
        this.assertStarting(session);
        // The session's browser: the same broker and checks as on macOS,
        // reached over the environment's channel with a session token that
        // dies with the binding (close, failure or a lost route).
        const binding = await this.browserBroker.createSession({ sessionId: session.sessionId, profileId: id, browserProfileId, context: session.launchContext,
          readSshConnections: () => this.readSessionSshConnections(session), transport: 'direct' });
        const registration = this.wslFence().registerBrowser(binding.call);
        const bound = { ...binding, dispose: async () => { registration.revoke(); await binding.dispose(); } };
        try { this.assertStarting(session); }
        catch (error) { await this.retainLaunchCleanup(session, 'browserBinding', bound); throw error; }
        session.browserBinding = bound;
        session.browserName = binding.browser.name;
        wslBrowserToken = registration.token;
        session.secrets.push(registration.token);
      } else if (kind === 'claude-code') {
        const installation = await this.claudeInstaller({ home: directories.home, source: session.claudeInstallSource,
          findHostExecutable: () => this.claudeExecutableResolver({ hostHome: this.hostHome, platform: process.platform, additionalExecutablePaths: this.additionalExecutablePaths }),
          downloadContext: { proxyUrl: endpoint, signal: session.abortController.signal },
          onProgress: progress => this.installProgress(session, progress) });
        this.assertStarting(session);
        const binding = await this.browserBroker.createSession({ sessionId: session.sessionId, profileId: id, browserProfileId, context: session.launchContext,
          readSshConnections: () => this.readSessionSshConnections(session),
          prepareCredentials: () => this.prepareClaudeCredentials(session, directories.home) });
        try { this.assertStarting(session); }
        catch (error) { await this.retainLaunchCleanup(session, 'browserBinding', binding); throw error; }
        session.browserBinding = binding;
        session.browserName = binding.browser.name;
        linkShim = { directory: linkShim.directory, ...binding.environment };
        for (const [key, value] of Object.entries(binding.environment)) if (/TOKEN|SECRET/.test(key) && typeof value === 'string') session.secrets.push(value);
        const environment = { ...withSsh(this.childEnvironment(directories, timezone, endpoint, session.launchContext.privacy, linkShim, session.launchContext.locale)), ...binding.environment };
        const prepared = await prepareClaudeSession({ sessionId: session.sessionId, directories, installation, mcpServer: binding.mcpServer, environment, privacy: session.launchContext.privacy });
        try { this.assertStarting(session); }
        catch (error) { await this.retainLaunchCleanup(session, 'claudeLaunch', prepared); throw error; }
        session.claudeLaunch = prepared;
        claudeLaunch = prepared;
      }
      if (linkShim?.ENVARA_LINK_TOKEN) session.secrets = [...new Set([...session.secrets, linkShim.ENVARA_LINK_TOKEN])];
      this.assertStarting(session);
      // Dedicated Claude terminals start at a normal prompt. Their private
      // PATH wrapper supplies the binding only when the user runs `claude`.
      let shell = this.shell(claudeLaunch?.environment ?? withSsh(this.childEnvironment(directories, timezone, endpoint, session.launchContext.privacy, linkShim, session.launchContext.locale)));
      // A loopback route (this session's bridge or the managed core listener)
      // is the environment's only network path for this whole process tree.
      // Fence it or refuse to start; never run it unfenced.
      session.networkFence = false;
      // Windows: the WSL fence applies only once its distro is installed;
      // without it, Windows terminals keep their earlier unfenced behaviour.
      const wslFence = this.networkFence?.kind === 'wsl' ? this.networkFence : null;
      const wslReady = wslFence && routePort ? await wslFence.available() : false;
      this.assertStarting(session);
      if (wslReady) {
        shell = await wslFence.wrap(shell, { routePort, endpoint, profileId: id, cwd, timezone,
          claude: wslClaude ? { accountId: account?.id ?? DEFAULT_CLAUDE_ACCOUNT, privacy: session.launchContext.privacy, browserToken: wslBrowserToken } : null,
          onFailure: error => { this.markWslFailure(session, error); void this.close({ sessionId: session.sessionId }).catch(() => {}); } });
        session.wslRelease = shell.release;
        session.networkFence = true;
        session.network = { ...session.network, fenced: true, fenceKind: 'wsl', description: '终端运行在隔离的 Linux 环境中，所有连接都只能经过此线路。' };
        const known = this.contexts.get(id);
        if (known) this.contexts.set(id, { ...known, network: session.network });
      } else if (routePort && this.networkFence && !wslFence) {
        const sshProtection = session.sshBinding ? { protectedPaths: session.sshBinding.protectedPaths,
          readablePaths: session.sshBinding.readablePaths ?? session.sshBinding.readOnlyPaths,
          readOnlyPaths: session.sshBinding.readOnlyPaths, agentRoot: session.sshBinding.agentRoot,
          agentSocket: session.sshBinding.agentSocket,
          allowedSockets: session.sshBinding.allowedSockets ?? [],
          deniedAgentSockets: typeof process.env.SSH_AUTH_SOCK === 'string' && path.isAbsolute(process.env.SSH_AUTH_SOCK)
            ? [process.env.SSH_AUTH_SOCK] : [] } : null;
        shell = await this.networkFence.wrap(shell, { routePort, ...(kind === 'claude-code' ? { restrictDeviceIdentifiers: true } : {}),
          ...(sshProtection ? { sshProtection } : {}) });
        if (session.sshBinding && shell.sshPrivateKeyProtection !== true)
          throw codeError('SSH 私钥读取保护未确认，未启动终端。', 'TERMINAL_SSH_PROTECTION_UNAVAILABLE');
        session.sshPrivateKeyProtection = !!session.sshBinding && shell.sshPrivateKeyProtection === true;
        if (kind === 'claude-code' && shell.deviceIdentifierRestrictions !== true)
          throw codeError('设备标识读取限制未确认，未启动 Claude 终端。', 'TERMINAL_DEVICE_IDENTIFIERS_UNAVAILABLE');
        session.deviceIdentifierRestrictions = kind === 'claude-code' && shell.deviceIdentifierRestrictions === true;
        session.networkFence = true;
        session.network = { ...session.network, fenced: true, description: '围栏阻止直接公网连接。本地开发服务仍可访问，其联网不受此围栏控制。' };
        const known = this.contexts.get(id);
        if (known) this.contexts.set(id, { ...known, network: session.network });
      }
      this.assertStarting(session);
      const spawned = this.ptyFactory(shell.executable, shell.args, { name: 'xterm-256color', cols: session.columns, rows: session.rows, cwd, env: shell.environment, ...(process.platform === 'win32' ? {} : { encoding: 'utf8' }), handleFlowControl: false }); // node-pty on Windows always emits UTF-8 strings and warns on `encoding`.
      const pty = typeof spawned?.then === 'function' ? await spawned : spawned;
      // The native factory is synchronous. An injected asynchronous factory can
      // still return a resource after close; reclaim it instead of reusing the
      // earlier empty cleanup result or leaving an untracked process.
      const cancelled = this.closed || session.startCancelled || session.finished || session.status !== 'starting';
      if (cancelled) {
        await session.finishing?.catch(() => {});
        session.finished = false; session.status = 'closing';
        session.cleanupPromise = null; session.finishing = null;
      }
      session.pty = pty;
      if (!session.pty || typeof session.pty.onData !== 'function' || typeof session.pty.onExit !== 'function') throw codeError('原生终端接口无效。', 'TERMINAL_PTY_UNAVAILABLE');
      session.protocol = new TerminalProtocol({ columns: session.columns, rows: session.rows, getTheme: this.getTheme,
        write: data => {
          if (!session.finished && !session.finishing && ['starting', 'running'].includes(session.status) && session.pty === pty) pty.write(data);
        },
        onPressure: paused => { session.protocolPaused = paused; this.updatePtyPressure(session); } });
      if (typeof pty.on === 'function') {
        const closed = () => this.markPtyDiagnostic('terminal.pty-close');
        pty.on('close', closed);
        session.disposables.push({ dispose: () => {
          if (typeof pty.off === 'function') pty.off('close', closed);
          else pty.removeListener?.('close', closed);
        } });
      }
      session.capturePromise = Promise.resolve().then(() => this.processControl.capture(session.pty.pid)).then(identity => { session.identity = identity; return identity; });
      if (!cancelled) session.disposables.push(session.pty.onData(data => this.receive(session, data)));
      session.disposables.push(session.pty.onExit(event => { this.markPtyDiagnostic('terminal.pty-exit'); session.nativeExited = true; void this.finish(session, event).catch(() => {}); }));
      if (cancelled) this.assertStarting(session);
      await session.capturePromise;
      if (session.networkFailure) this.assertStarting(session);
      if (session.status === 'starting' && !session.finished && !session.finishing) {
        const accountName = account?.id === DEFAULT_CLAUDE_ACCOUNT && account.name === '默认' ? null : account?.name;
        const entry = await this.savedTerminals.upsert({ profileId: id, name: (accountName ?? session.launchContext.name ?? id).trim().slice(0, 80) || id.slice(0, 80), kind,
          cwd, browserProfileId: kind === 'claude-code' ? browserProfileId : this.linkBrowser(id) ?? id, claudeAccountId: account?.id ?? null,
          networkRef: terminalEntryNetwork(session.launchContext) });
        session.savedTerminalId = entry.id; session.savedTerminalName = entry.name;
        this.assertStarting(session);
        session.status = 'running'; this.emit(session, 'status', { status: 'running', savedTerminalId: entry.id, savedTerminalName: entry.name,
          keychainWarningCode: session.keychainWarningCode ?? null });
      }
      this.pruneSessions();
      return this.metadata(session);
    } catch (error) {
      if (error.sshCleanup) await this.retainLaunchCleanup(session, 'sshBinding', { dispose: error.sshCleanup });
      if (typeof error?.claudeCleanup === 'function') {
        // Failed preparation returns the same private retry authority.
        await this.retainLaunchCleanup(session, 'claudeLaunch', { cleanup: error.claudeCleanup });
      }
      const reported = session.networkFailure ? codeError(session.networkFailure.message, session.networkFailure.code)
        : (session.startCancelled || this.closed) && !error?.code?.startsWith('CLAUDE_KEYCHAIN_') ? codeError('终端启动已取消。', 'TERMINAL_START_CANCELLED') : storageFailure(error);
      session.error ??= this.redact(session, reported.message ?? '终端无法启动。', true);
      session.errorCode ??= reported.code ?? 'TERMINAL_START_FAILED';
      session.keychainDiagnostic ??= sanitizeClaudeKeychainDiagnostic(reported.keychainDiagnostic);
      session.status = 'closing';
      try { await this.cleanup(session); session.finished = true; session.status = reported.code === 'TERMINAL_START_CANCELLED' ? 'closed' : 'error'; this.releaseLaunchContext(session); }
      catch { session.cleanupError = '终端进程清理未完成，请重试关闭会话。'; }
      this.emit(session, 'status', { status: session.status, error: session.error, errorCode: session.errorCode, ...(session.cleanupError ? { cleanupError: session.cleanupError } : {}) });
      this.pruneSessions();
      const diagnostic = sanitizeClaudeKeychainDiagnostic(session.keychainDiagnostic);
      throw Object.assign(codeError(session.error, session.errorCode), diagnostic ? { keychainDiagnostic: diagnostic } : {});
    }
  }
  releaseLaunchContext(session) {
    session.protocol?.dispose(); session.protocol = null;
    session.launchContext = null;
    session.secrets = [];
    session.secretTail = '';
    session.bridge = null;
    session.pty = null;
    session.identity = null;
    session.capturePromise = null;
    session.browserBinding = null;
    session.browserRevocation = null;
    session.sshBinding = null;
    session.sshRevocation = null;
    session.claudeLaunch = null;
    for (const disposable of session.disposables) disposable?.dispose?.();
    session.disposables = [];
  }
  redact(session, data, final = false) {
    let value = session.secretTail + String(data);
    session.secretTail = '';
    for (const secret of session.secrets) value = value.replaceAll(secret, '[redacted]');
    if (!final) {
      let length = 0;
      for (const secret of session.secrets) for (let count = Math.min(secret.length - 1, value.length); count > length; count--) if (value.endsWith(secret.slice(0, count))) { length = count; break; }
      if (length) { session.secretTail = value.slice(-length); value = value.slice(0, -length); }
    } else if (value && session.secrets.some(secret => secret.startsWith(value))) value = '[redacted]';
    return value;
  }
  receive(session, data) {
    if (session.finished || typeof data !== 'string') return;
    clearTimeout(session.secretTimer); session.secretTimer = null;
    this.deliver(session, this.redact(session, data));
    /* Output that splits a secret arrives in one burst, so a tail that could
     * start a secret waits only briefly. Without this, the echo of a typed
     * character that happens to begin a secret stays hidden until the next key. */
    if (session.secretTail) session.secretTimer = setTimeout(() => {
      session.secretTimer = null;
      if (session.finished || !session.secretTail) return;
      const held = session.secretTail; session.secretTail = '';
      this.deliver(session, held);
    }, SECRET_TAIL_FLUSH_MS);
  }
  deliver(session, value) {
    if (!value) return;
    // The one PTY parser sees the same live, redacted bytes as its views, before
    // replay limits or slow-view truncation. Snapshots never feed it again.
    if (session.protocol) {
      const parse = () => session.protocol.write(value);
      const pending = this.diagnostics?.step ? this.diagnostics.step('terminal.output', parse, { bytes: Buffer.byteLength(value) }) : parse();
      void pending.catch(() => {});
    }
    session.replay = tail(session.replay + value, MAX_REPLAY_BYTES);
    const buffer = Buffer.from(tail(value, MAX_QUEUE_BYTES));
    for (let start = 0; start < buffer.length;) {
      let end = Math.min(buffer.length, start + OUTPUT_CHUNK_BYTES);
      while (end < buffer.length && (buffer[end] & 0xc0) === 0x80) end--;
      this.emit(session, 'data', { data: buffer.subarray(start, end).toString('utf8') });
      start = end;
    }
  }
  pump(session) {
    if (session.pumping) return;
    session.pumping = true;
    queueMicrotask(() => { void (async () => {
      try {
        while (session.events.length) {
          const item = session.events.shift();
          session.queuedBytes -= item.bytes;
          try { await this.onEvent(item.event); } catch {}
          item.resolve();
          if (session.paused && session.queuedBytes < MAX_QUEUE_BYTES / 4 && !session.finished) { session.paused = false; this.updatePtyPressure(session); }
        }
      } finally { session.pumping = false; }
    })().catch(() => { session.pumping = false; }); });
  }
  emit(session, type, value = {}) {
    const event = { type, sessionId: session.sessionId, profileId: session.profileId, ...(session.requestId ? { requestId: session.requestId } : {}), sequence: ++session.sequence, ...value,
      ...(['status', 'exit'].includes(type) ? { keychainDiagnostic: sanitizeClaudeKeychainDiagnostic(session.keychainDiagnostic) } : {}) };
    const bytes = type === 'data' ? Buffer.byteLength(value.data) : 0;
    const delivery = new Promise(resolve => session.events.push({ event, bytes, resolve }));
    session.queuedBytes += bytes;
    while (session.queuedBytes > MAX_QUEUE_BYTES) {
      const index = session.events.findIndex(item => item.event.type === 'data');
      if (index < 0) break;
      const [removed] = session.events.splice(index, 1);
      session.queuedBytes -= removed.bytes; removed.resolve();
      if (!session.outputLimited) { session.outputLimited = true; this.emit(session, 'status', { status: session.status, message: '输出过快，已保留最近的终端输出。' }); }
    }
    if (session.queuedBytes > MAX_QUEUE_BYTES / 2 && !session.finished) { session.paused = true; this.updatePtyPressure(session); }
    this.pump(session);
    return delivery;
  }
  session(sessionId) {
    if (typeof sessionId !== 'string' || !/^term_[a-f0-9]{32}$/.test(sessionId)) throw codeError('终端会话标识无效。');
    const session = this.sessions.get(sessionId);
    if (!session) throw codeError('终端会话不存在。', 'TERMINAL_SESSION_NOT_FOUND');
    return session;
  }
  markPtyDiagnostic(stage) {
    try {
      this.diagnostics?.mark?.(stage);
      void this.diagnostics?.flush?.()?.catch?.(() => {});
    } catch { /* Timing evidence cannot change native stream behavior. */ }
  }
  updatePtyPressure(session) {
    const paused = !!(session.paused || session.protocolPaused);
    try {
      if (paused && !session.ptyPaused) { session.pty?.pause?.(); session.ptyPaused = true; }
      else if (!paused && session.ptyPaused && !session.finished) { session.pty?.resume?.(); session.ptyPaused = false; }
    } catch { /* A concurrent native close is handled by its normal lifecycle. */ }
  }
  async write({ sessionId, data }) {
    const session = this.session(sessionId);
    if (session.status !== 'running' || session.finished) throw codeError('终端已停止。', 'TERMINAL_NOT_RUNNING');
    if (typeof data !== 'string' || Buffer.byteLength(data) > MAX_WRITE_BYTES) throw codeError('终端输入过大，请分段发送。', 'TERMINAL_INPUT_LIMIT');
    const operation = () => { session.pty.write(data); return { accepted: true }; };
    return this.diagnostics?.step ? this.diagnostics.step('terminal.write', operation, { bytes: Buffer.byteLength(data) }) : operation();
  }
  async resize({ sessionId, columns, rows }) {
    const session = this.session(sessionId);
    if (session.status !== 'running' || session.finished) throw codeError('终端已停止。', 'TERMINAL_NOT_RUNNING');
    const cols = integer(columns, session.columns, 20, 400); const height = integer(rows, session.rows, 5, 150);
    const operation = async () => {
      const apply = () => {
        if (session.status !== 'running' || session.finished) throw codeError('终端已停止。', 'TERMINAL_NOT_RUNNING');
        session.pty.resize(cols, height); session.columns = cols; session.rows = height;
      };
      if (session.protocol) {
        if (!await session.protocol.resize(cols, height, apply)) throw codeError('终端已停止。', 'TERMINAL_NOT_RUNNING');
      } else apply();
      return this.metadata(session);
    };
    return this.diagnostics?.step ? this.diagnostics.step('terminal.resize', operation) : operation();
  }
  async stopUnidentifiedPty(session) {
    let listener, timer;
    try {
      const exited = new Promise(resolve => {
        // Listen before signaling: native node-pty can report exit immediately.
        listener = session.pty.onExit(() => { session.nativeExited = true; resolve(true); });
        timer = setTimeout(() => resolve(false), FALLBACK_EXIT_TIMEOUT_MS);
      });
      session.pty.kill();
      if (!session.nativeExited && !await exited) throw new Error('exit not confirmed');
    } catch { throw codeError('终端仍有未退出的子进程。', 'TERMINAL_CLEANUP_FAILED'); }
    finally { clearTimeout(timer); try { listener?.dispose?.(); } catch {} }
  }
  async cleanup(session) {
    session.protocol?.dispose();
    if (session.cleanupPromise) return session.cleanupPromise;
    session.cleanupPromise = Promise.resolve().then(async () => {
      let failure;
      const attempt = async operation => { try { await operation(); } catch (error) { failure ??= error; } };
      // Revoke first. A private-directory removal failure must never skip the
      // process family, proxy bridge, or other independently owned resources.
      // Native preparation is bounded and owns its staging cleanup. Wait for
      // its result rather than kill it midway through publishing a selector.
      if (session.keychainPreparation) await session.keychainPreparation.catch(() => {});
      await attempt(async () => {
        if (session.sshRevocation) {
          try { await session.sshRevocation; } catch (error) { session.sshRevocation = null; throw error; }
        } else await session.sshBinding?.dispose();
      });
      await attempt(async () => {
        if (session.browserRevocation) {
          try { await session.browserRevocation; } catch (error) { session.browserRevocation = null; throw error; }
        } else await session.browserBinding?.dispose();
      });
      await attempt(async () => {
        if (session.capturePromise && !session.identity) await session.capturePromise.catch(() => {});
        if (session.pty && session.identity) {
          const result = await this.processControl.close({ pty: session.pty, identity: session.identity });
          if (result?.ok === false) throw codeError('终端仍有未退出的子进程。', 'TERMINAL_CLEANUP_FAILED');
        } else if (session.pty && !session.finished && !session.nativeExited) {
          // Without a captured identity this is the only remaining cleanup
          // handle. A refused kill must keep it available for explicit retry.
          await this.stopUnidentifiedPty(session);
        }
      });
      // The environment outlives this shell only while its other terminals run.
      await attempt(async () => { const release = session.wslRelease; session.wslRelease = null; await release?.(); });
      await attempt(() => session.bridge?.close());
      await attempt(() => session.claudeLaunch?.cleanup());
      if (failure) {
        if (session.networkFailure) {
          session.cleanupError = '终端进程清理未完成，请重试关闭会话。';
          this.emit(session, 'status', { status: 'closing', error: session.error, errorCode: session.errorCode, cleanupError: session.cleanupError });
        }
        throw failure;
      }
      // Closing a terminal cannot repair an uncertain native preparation or
      // erase the diagnostic that its retained files/settings need inspection.
      session.cleanupError = session.keychainPreparationIssue ?? null;
    });
    // A later explicit Close can retry a failed filesystem cleanup.
    void session.cleanupPromise.catch(() => { session.cleanupPromise = null; });
    return session.cleanupPromise;
  }
  async finish(session, event = {}) {
    if (session.finished) return;
    if (session.finishing) return session.finishing;
    const closing = session.status === 'closing';
    session.status = 'closing';
    session.finishing = Promise.resolve().then(async () => {
      if (session.finished) return;
      clearTimeout(session.secretTimer); session.secretTimer = null;
      const pending = this.redact(session, '', true);
      if (pending) { session.replay = tail(session.replay + pending, MAX_REPLAY_BYTES); this.emit(session, 'data', { data: pending }); }
      if (Number.isInteger(event.exitCode)) session.exitCode = event.exitCode;
      try { await this.cleanup(session); }
      catch (error) { session.cleanupError = '终端进程清理未完成，请查看应用状态。'; session.error ??= session.cleanupError; this.emit(session, 'status', { status: 'closing', error: session.error, ...(session.errorCode ? { errorCode: session.errorCode } : {}), cleanupError: session.cleanupError }); throw error; }
      session.finished = true; session.status = session.networkFailure ? 'error' : closing ? 'closed' : 'exited';
      this.releaseLaunchContext(session);
      this.emit(session, 'exit', { exitCode: session.exitCode ?? null, status: session.status, ...(session.error ? { error: session.error } : {}), ...(session.errorCode ? { errorCode: session.errorCode } : {}), ...(Number.isInteger(event.signal) ? { signal: event.signal } : {}) });
      this.pruneSessions();
    });
    void session.finishing.catch(() => { session.finishing = null; });
    return session.finishing;
  }
  async close({ sessionId }) {
    const session = this.session(sessionId);
    session.abortController?.abort();
    if (session.finished) { await this.cleanup(session); return this.metadata(session); }
    if (session.status === 'starting') session.startCancelled = true;
    session.status = 'closing'; this.emit(session, 'status', { status: 'closing', ...(session.error ? { error: session.error } : {}), ...(session.errorCode ? { errorCode: session.errorCode } : {}), ...(session.cleanupError ? { cleanupError: session.cleanupError } : {}) });
    await this.cleanup(session);
    if (!session.finished) await this.finish(session);
    return this.metadata(session);
  }
  pruneSessions() {
    const finished = [...this.sessions.values()].filter(session => session.finished);
    while (finished.length > 32) this.sessions.delete(finished.shift().sessionId);
  }
  /* The Envara Linux environment (Windows). Status is read-only; setup and
   * removal are explicit user actions and never run while its terminals do. */
  wslFence() { return this.networkFence?.kind === 'wsl' ? this.networkFence : null; }
  /** macOS natively; Windows inside the Linux environment. */
  claudeSupported() { return this.claudePlatform === 'darwin' || (this.claudePlatform === 'win32' && !!this.wslFence()); }
  wslSessionsOpen() { return [...this.sessions.values()].some(session => !session.finished && session.wslRelease); }
  async linuxEnvironmentStatus() {
    const fence = this.wslFence();
    if (!fence) return { supported: false };
    try { return await fence.status(); }
    catch (error) { return { supported: true, error: error.message, errorCode: error.code ?? 'WSL_UNAVAILABLE' }; }
  }
  async setupLinuxEnvironment() {
    const fence = this.wslFence();
    if (!fence) throw codeError('此系统不使用 Linux 隔离环境。', 'WSL_UNSUPPORTED');
    if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
    return fence.setup();
  }
  async updateLinuxEnvironment() {
    const fence = this.wslFence();
    if (!fence) throw codeError('此系统不使用 Linux 隔离环境。', 'WSL_UNSUPPORTED');
    if (this.wslSessionsOpen()) throw codeError('请先关闭所有在 Linux 隔离环境中运行的终端。', 'TERMINAL_RUNNING');
    return fence.update();
  }
  async removeLinuxEnvironment() {
    const fence = this.wslFence();
    if (!fence) throw codeError('此系统不使用 Linux 隔离环境。', 'WSL_UNSUPPORTED');
    if (this.wslSessionsOpen()) throw codeError('请先关闭所有在 Linux 隔离环境中运行的终端。', 'TERMINAL_RUNNING');
    return fence.remove();
  }
  async removeProfile({ id }) {
    return this.serialized(id, async () => {
      if (this.closed) throw codeError('应用正在退出。', 'APP_CLOSING');
      if (this.active(id)) throw codeError('请先关闭此环境的终端。', 'TERMINAL_RUNNING');
      const namespace = path.join(this.profilesDir, id);
      const parentInfo = await lstat(this.profilesDir);
      if (!parentInfo.isDirectory() || parentInfo.isSymbolicLink() || await realpath(this.profilesDir) !== this.profilesDir) throw codeError('终端配置目录包含不安全的链接。', 'TERMINAL_UNSAFE_PATH');
      let exists = false;
      try {
        const info = await lstat(namespace); exists = true;
        if (!info.isDirectory() || info.isSymbolicLink() || await realpath(namespace) !== namespace) throw codeError('终端配置目录包含不安全的链接。', 'TERMINAL_UNSAFE_PATH');
      } catch (error) { if (error.code !== 'ENOENT') throw error; }
      const selected = this.settings.get(id)?.cwd;
      const preserve = selected && (selected === namespace || selected.startsWith(`${namespace}${path.sep}`));
      await this.updateSettings(id, () => undefined);
      if (exists && !preserve) await rm(namespace, { recursive: true, force: true });
      await this.claudeAccounts.removeProfile(id);
      await this.savedTerminals.removeProfile(id);
      await this.sshManager?.removeProfile?.({ id });
      // Its Linux home holds its sign-ins: deleting the environment deletes it.
      let linuxDataError = null;
      try { await this.wslFence()?.purge(id); } catch (error) { linuxDataError = error.message; }
      this.contexts.delete(id);
      for (const session of this.sessions.values()) if (session.profileId === id) this.sessions.delete(session.sessionId);
      return { profileId: id, removed: true, configRemoved: !preserve, ...(preserve ? { reason: 'SELECTED_DIRECTORY_PRESERVED' } : {}), ...(linuxDataError ? { linuxDataError } : {}) };
    });
  }
  async shutdown() {
    this.closed = true;
    // A download may be awaiting inside the profile queue. Cancel it before
    // waiting for that queue, otherwise shutdown cannot reach session cleanup.
    for (const session of this.sessions.values()) session.abortController?.abort();
    await this.ready;
    await Promise.allSettled([...this.profileQueues.values()]);
    await this.settingsQueue;
    const results = await Promise.allSettled([...this.sessions.values()].filter(session => !session.finished).map(session => this.close({ sessionId: session.sessionId })));
    const rejected = results.find(result => result.status === 'rejected');
    let sshFailure;
    try { await this.sshManager?.close(); } catch (error) { sshFailure = error; }
    try { await this.networkFence?.close?.(); } catch (error) { sshFailure ??= error; }
    if (rejected) throw rejected.reason;
    if (sshFailure) throw sshFailure;
  }
}
