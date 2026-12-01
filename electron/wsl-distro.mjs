// The Envara WSL distro on Windows: whether WSL and the distro are there, the
// first import from the bundled rootfs (checked against its manifest), and the
// way every command reaches it. Commands always go through `wsl.exe --exec`,
// which passes arguments unchanged; `wsl.exe --` re-parses them through a shell.
import { spawn as spawnProcess } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { access, mkdir, readFile } from 'node:fs/promises';
import path from 'node:path';

export const WSL_DISTRO_NAME = 'Envara';
export const ENVCTL = '/opt/envara/envctl';
/** Envara's own files in the distro, with where the manifest keeps their digests. */
export const ENVARA_FILES = Object.freeze([
  [manifest => manifest.envara?.envctl?.sha256, '/opt/envara/envctl'],
  [manifest => manifest.envara?.agent?.sha256, '/opt/envara/envara-wsl-agent'],
  [manifest => manifest.envara?.mihomo?.sha256, '/opt/envara/mihomo'],
  [manifest => manifest.envara?.wslConf, '/etc/wsl.conf'],
  [manifest => manifest.envara?.profile, '/etc/profile.d/envara.sh'],
  [manifest => manifest.envara?.claudeWrapper, '/opt/envara/bin/claude'],
]);
export function envaraFileDigests(manifest) {
  return Object.fromEntries(ENVARA_FILES.map(([digest, file]) => [file, digest(manifest)]));
}
/* Runs as root inside the distro: stdin is the bundled rootfs, $1 the
 * sha256sum lines for the files to take from it. Nothing is replaced unless
 * every file matches; each one then moves into place by rename. */
export const UPDATE_SCRIPT = `set -eu
stage=$(mktemp -d /var/tmp/envara-update.XXXXXX)
trap 'rm -rf "$stage"' EXIT
tar -xzf - -C "$stage" ./opt/envara ./etc/wsl.conf ./etc/profile.d/envara.sh
cd "$stage"
printf '%s' "$1" | sha256sum --quiet -c -
for f in opt/envara/envctl opt/envara/envara-wsl-agent opt/envara/mihomo opt/envara/bin/claude etc/wsl.conf etc/profile.d/envara.sh; do
  mkdir -p "/$(dirname "$f")"
  cp -p "$f" "/$f.envara-new"
  chown 0:0 "/$f.envara-new"
  mv -f "/$f.envara-new" "/$f"
done
rm -rf /opt/envara/licenses.envara-new
cp -a opt/envara/licenses /opt/envara/licenses.envara-new
rm -rf /opt/envara/licenses
mv /opt/envara/licenses.envara-new /opt/envara/licenses
echo updated`;
const codeError = (message, code, detail = null) => Object.assign(new Error(message), { code, ...(detail ? { detail } : {}) });

export function wslExecutable(environment = process.env) {
  return path.win32.join(environment.SystemRoot || environment.windir || 'C:\\Windows', 'System32', 'wsl.exe');
}

/** wsl.exe writes its own messages (not the distro's output) as UTF-16LE. */
export function decodeWslText(bytes) {
  const buffer = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes ?? '');
  let zeros = 0;
  for (let i = 1; i < Math.min(buffer.length, 200); i += 2) if (buffer[i] === 0) zeros++;
  const utf16 = buffer.length >= 2 && zeros * 2 >= Math.min(buffer.length, 200) / 2 - 1;
  return (utf16 ? buffer.toString('utf16le') : buffer.toString('utf8')).replace(/^\uFEFF/, '');
}

/** Names from `wsl.exe --list --quiet`. */
export function parseDistroList(text) {
  return text.split(/\r?\n/).map(line => line.replace(/\0/g, '').trim()).filter(Boolean);
}

/** Arguments that run `command` (an argv array) as root in the distro. */
export function rootArgs(distro, command) {
  if (!Array.isArray(command) || !command.length || command.some(part => typeof part !== 'string' || part.includes('\0'))) throw new TypeError('Invalid WSL command.');
  return ['-d', distro, '-u', 'root', '--exec', ...command];
}

/** The only variables wsl.exe itself needs; WSLENV is empty so none of them,
 *  and nothing else from Envara's environment, reaches the distro. */
export function wslProcessEnvironment(environment = process.env) {
  const keep = {};
  for (const key of ['SystemRoot', 'windir', 'SystemDrive', 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'TEMP', 'TMP', 'ComSpec', 'PROCESSOR_ARCHITECTURE', 'NUMBER_OF_PROCESSORS', 'OS']) {
    const found = Object.keys(environment).find(name => name.toLowerCase() === key.toLowerCase());
    if (found && typeof environment[found] === 'string') keep[key] = environment[found];
  }
  keep.PATH = path.win32.join(keep.SystemRoot || 'C:\\Windows', 'System32');
  keep.WSLENV = '';
  return keep;
}

async function fileSha256(file) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  return hash.digest('hex');
}

export class WslDistro {
  constructor({ name = WSL_DISTRO_NAME, executable = wslExecutable(), installDir, rootfsPath, manifestPath, spawn = spawnProcess, environment = process.env } = {}) {
    if (!/^[A-Za-z][A-Za-z0-9._-]{0,63}$/.test(name)) throw new TypeError('Invalid WSL distro name.');
    Object.assign(this, { name, executable, installDir, rootfsPath, manifestPath, spawnImpl: spawn });
    this.environment = wslProcessEnvironment(environment);
  }

  /** Runs wsl.exe with raw arguments; resolves { code, stdout, stderr } as Buffers. */
  run(args, { input = null, timeoutMs = 120000 } = {}) {
    return new Promise((resolve, reject) => {
      const child = this.spawnImpl(this.executable, args, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, env: this.environment });
      const out = [], err = [];
      const timer = setTimeout(() => { child.kill(); reject(codeError('WSL 没有及时响应。', 'WSL_TIMEOUT')); }, timeoutMs);
      child.stdout.on('data', d => out.push(d)); child.stderr.on('data', d => err.push(d));
      child.on('error', error => { clearTimeout(timer); reject(codeError('无法运行 WSL。', 'WSL_UNAVAILABLE', error.message)); });
      child.on('close', code => { clearTimeout(timer); resolve({ code, stdout: Buffer.concat(out), stderr: Buffer.concat(err) }); });
      child.stdin.on('error', () => {});
      child.stdin.end(input ?? undefined);
    });
  }

  /** A root command in the distro with `file` streamed to its stdin; resolves { code, stdout, stderr } as text. */
  runWithFile(command, file, { timeoutMs = 600000 } = {}) {
    return new Promise((resolve, reject) => {
      const child = this.spawnImpl(this.executable, rootArgs(this.name, command), { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, env: this.environment });
      const out = [], err = [];
      const timer = setTimeout(() => { child.kill(); reject(codeError('WSL 没有及时响应。', 'WSL_TIMEOUT')); }, timeoutMs);
      child.stdout.on('data', d => out.push(d)); child.stderr.on('data', d => err.push(d));
      child.on('error', error => { clearTimeout(timer); reject(codeError('无法运行 WSL。', 'WSL_UNAVAILABLE', error.message)); });
      child.on('close', code => { clearTimeout(timer); resolve({ code, stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8') }); });
      child.stdin.on('error', () => {});
      createReadStream(file).on('error', () => child.stdin.destroy()).pipe(child.stdin);
    });
  }

  /** A long-running root command in the distro, stdio as pipes. */
  spawn(command) {
    return this.spawnImpl(this.executable, rootArgs(this.name, command), { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, env: this.environment });
  }

  /** { wsl: whether WSL 2 answers, installed: whether the Envara distro exists }. */
  async status() {
    let result;
    try { result = await this.run(['--list', '--quiet'], { timeoutMs: 30000 }); }
    catch (error) { if (error.code === 'WSL_UNAVAILABLE') return { wsl: false, installed: false }; throw error; }
    if (result.code !== 0) return { wsl: false, installed: false };
    return { wsl: true, installed: parseDistroList(decodeWslText(result.stdout)).some(name => name.toLowerCase() === this.name.toLowerCase()) };
  }

  /** Whether this build carries the rootfs and its manifest. */
  async bundled() {
    try { await access(this.rootfsPath); await access(this.manifestPath); return true; } catch { return false; }
  }

  async manifest() {
    const manifest = JSON.parse(await readFile(this.manifestPath, 'utf8'));
    if (manifest?.schema !== 'envara.wsl-rootfs' || manifest.schemaVersion !== 1 || !/^[a-f0-9]{64}$/.test(manifest.rootfs?.sha256 ?? '')
      || !Number.isSafeInteger(manifest.envara?.envctl?.version)
      || Object.values(envaraFileDigests(manifest)).some(digest => !/^[a-f0-9]{64}$/.test(digest ?? ''))) throw codeError('Linux 隔离环境的清单无效。', 'WSL_ROOTFS_INVALID');
    return manifest;
  }

  /** Imports the bundled rootfs after checking it against its manifest. */
  async import() {
    const manifest = await this.manifest();
    if (await fileSha256(this.rootfsPath) !== manifest.rootfs.sha256) throw codeError('Linux 隔离环境文件校验失败。', 'WSL_ROOTFS_INVALID');
    await mkdir(this.installDir, { recursive: true });
    const result = await this.run(['--import', this.name, this.installDir, this.rootfsPath, '--version', '2'], { timeoutMs: 600000 });
    if (result.code !== 0) {
      console.warn(`Envara Linux environment import failed: ${(decodeWslText(result.stdout).trim() || decodeWslText(result.stderr).trim()).slice(0, 600)}`);
      throw codeError('导入 Linux 隔离环境失败。', 'WSL_IMPORT_FAILED');
    }
    return this.verify(manifest);
  }

  /** Digests of Envara's own files as installed; a missing file reads as null. */
  async installedDigests() {
    const files = ENVARA_FILES.map(([, file]) => file);
    const result = await this.run(rootArgs(this.name, ['/usr/bin/sha256sum', ...files]), { timeoutMs: 60000 });
    const found = Object.fromEntries(result.stdout.toString('utf8').split('\n').map(line => /^([a-f0-9]{64}) [ *](\/\S+)$/.exec(line)).filter(Boolean).map(m => [m[2], m[1]]));
    return Object.fromEntries(files.map(file => [file, found[file] ?? null]));
  }

  /** Envara's files that differ from what this app carries (empty when current). */
  async outdatedFiles(manifest = null) {
    manifest ??= await this.manifest();
    const expected = envaraFileDigests(manifest), installed = await this.installedDigests();
    return Object.keys(expected).filter(file => installed[file] !== expected[file]);
  }

  /** The installed distro must hold exactly the Envara files this app was built with. */
  async verify(manifest = null) {
    manifest ??= await this.manifest();
    const outdated = await this.outdatedFiles(manifest);
    if (outdated.length) throw Object.assign(codeError('Linux 隔离环境需要更新，请在新建终端时更新。', 'WSL_DISTRO_OUTDATED'), { files: outdated });
    return { version: manifest.envara.envctl.version };
  }

  /** Replaces only Envara's own files with the bundled ones; homes, accounts
   *  and Debian packages stay. Works whatever envctl the distro has: the
   *  script comes from here and the files from the bundled rootfs (stdin),
   *  all checked against the manifest before anything is replaced. */
  async update() {
    const manifest = await this.manifest();
    if (await fileSha256(this.rootfsPath) !== manifest.rootfs.sha256) throw codeError('Linux 隔离环境文件校验失败。', 'WSL_ROOTFS_INVALID');
    const checks = Object.entries(envaraFileDigests(manifest)).map(([file, digest]) => `${digest}  .${file}`).join('\n') + '\n';
    const result = await this.runWithFile(['/bin/sh', '-c', UPDATE_SCRIPT, 'envara-update', checks], this.rootfsPath);
    if (result.code !== 0) {
      console.warn(`Envara Linux environment update failed: ${result.stderr.trim().slice(0, 600)}`);
      throw codeError('更新 Linux 隔离环境失败。', 'WSL_UPDATE_FAILED');
    }
    // wsl.conf applies from the next start of the distro.
    await this.run(['--terminate', this.name], { timeoutMs: 60000 });
    return this.verify(manifest);
  }

  async unregister() {
    const result = await this.run(['--unregister', this.name], { timeoutMs: 120000 });
    if (result.code !== 0) throw codeError('注销 Linux 隔离环境失败。', 'WSL_UNREGISTER_FAILED');
  }
}
