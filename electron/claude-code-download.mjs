import https from 'node:https';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';
import { constants } from 'node:fs';
import { lstat, open, realpath, rm } from 'node:fs/promises';
import { HttpsProxyAgent } from 'https-proxy-agent';

export const CLAUDE_RELEASE_BASE = 'https://downloads.claude.ai/claude-code-releases/';
const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const MAX_BINARY = 512 * 1024 * 1024;
const failure = code => Object.assign(new Error(code), { code });
const abort = signal => { if (signal?.aborted) throw failure('CLAUDE_CODE_DOWNLOAD_CANCELLED'); };

function proxyAgent(proxyUrl, signal) {
  try {
    const proxy = new URL(proxyUrl);
    // The terminal already resolved this exact route to its managed listener or
    // owned bridge. Hostnames, remote proxies and implicit/system routes cannot
    // enter this download path. CONNECT delegates destination DNS to the proxy.
    if (proxy.protocol !== 'http:' || !['127.0.0.1', '[::1]'].includes(proxy.hostname)
      || !proxy.port || proxy.pathname !== '/' || proxy.search || proxy.hash) throw new Error();
    const username = decodeURIComponent(proxy.username), password = decodeURIComponent(proxy.password);
    if (/[\0\r\n]/.test(username + password)) throw new Error();
    const headers = username || password ? () => ({ 'Proxy-Authorization': `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}` }) : undefined;
    // The agent's debug URI contains no credentials; auth is a private callback.
    proxy.username = ''; proxy.password = '';
    return new HttpsProxyAgent(proxy, { signal, headers });
  } catch { throw failure('CLAUDE_CODE_DOWNLOAD_ROUTE_REQUIRED'); }
}

async function verifyMacSignature(filename, { signal }) {
  const requirement = '=anchor apple generic and identifier "com.anthropic.claude-code" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "Q6L2SF6YDW"';
  try {
    await promisify(execFile)('/usr/bin/codesign', ['--verify', '--strict', '--all-architectures', '-R', requirement, filename], { signal, timeout: 60000, maxBuffer: 16384 });
  } catch { abort(signal); throw failure('CLAUDE_CODE_DOWNLOAD_SIGNATURE_FAILED'); }
}

const integrityFailure = () => failure('CLAUDE_CODE_DOWNLOAD_INTEGRITY_FAILED');
const downloadFailure = () => failure('CLAUDE_CODE_DOWNLOAD_FAILED');
const transient = () => Object.assign(downloadFailure(), { retryable: true });
const retryableTransport = new Set([
  'ECONNRESET', 'ECONNABORTED', 'EPIPE', 'ETIMEDOUT', 'ENETDOWN', 'ENETUNREACH', 'EHOSTUNREACH',
  'EAI_AGAIN', 'ERR_STREAM_PREMATURE_CLOSE', 'ERR_TLS_HANDSHAKE_TIMEOUT',
]);

async function retry(signal, report, progress, run, baseDelayMs) {
  let wait = baseDelayMs;
  for (let attempt = 1; ; attempt++) {
    signal.throwIfAborted();
    report(progress());
    signal.throwIfAborted();
    try { return await run(); }
    catch (error) {
      signal.throwIfAborted();
      if (!error.retryable) throw error;
      // Keep every view on the same cancellable countdown, including a
      // terminal window opened halfway through a long retry delay.
      for (let remaining = wait; remaining > 0; remaining -= 1000) {
        signal.throwIfAborted();
        report({ ...progress(), phase: 'retrying', attempt: attempt + 1, retryAfterSeconds: Math.ceil(remaining / 1000) });
        await delay(Math.min(remaining, 1000), undefined, { signal });
      }
      wait = Math.min(wait * 2, 30_000);
    }
  }
}

// Bound each connection separately, including the proxy handshake before
// https.request receives a socket. A stalled request never aborts the job.
async function* requestChunks(context, relative, offset, checkHeaders) {
  const { base, proxyUrl, signal, tlsOptions, connectTimeoutMs, slowWindowMs } = context;
  const attempt = new AbortController();
  const stop = () => attempt.abort(signal.reason);
  const timeout = () => attempt.abort(transient());
  signal.throwIfAborted();
  signal.addEventListener('abort', stop, { once: true });
  const connectTimer = setTimeout(timeout, connectTimeoutMs);
  let agent, response, speedTimer;
  try {
    agent = proxyAgent(proxyUrl, attempt.signal);
    const headers = { Accept: '*/*', 'Accept-Encoding': 'identity', 'User-Agent': 'Envara (Claude native installer)' };
    if (offset) headers.Range = `bytes=${offset}-`;
    response = await new Promise((resolve, reject) => {
      const request = https.get(new URL(relative, base), { ...tlsOptions, agent, headers,
        rejectUnauthorized: true, signal: attempt.signal }, resolve);
      request.once('error', reject);
    });
    clearTimeout(connectTimer);
    const status = response.statusCode;
    if ([408, 425, 429].includes(status) || status >= 500) throw transient();
    if (status !== 200 && !(offset && (status === 206 || status === 416))) throw downloadFailure();
    if (response.headers['content-encoding'] && response.headers['content-encoding'] !== 'identity') throw downloadFailure();
    await checkHeaders(response);
    // Sample a rolling window so even connections that dribble a few bytes
    // at a time are replaced. A burst before a long pause ages out.
    let received = 0;
    const samples = [{ time: performance.now(), bytes: 0 }];
    speedTimer = setInterval(() => {
      const now = performance.now();
      while (samples.length > 1 && now - samples[1].time >= slowWindowMs) samples.shift();
      const elapsed = now - samples[0].time;
      if (elapsed >= slowWindowMs && received - samples[0].bytes < 1024 * elapsed / 1000) timeout();
      samples.push({ time: now, bytes: received });
    }, Math.min(1000, slowWindowMs));
    for await (const chunk of response) {
      attempt.signal.throwIfAborted();
      received += chunk.length;
      yield chunk;
    }
    attempt.signal.throwIfAborted();
  } catch (error) {
    attempt.signal.throwIfAborted();
    // The agent reports a CONNECT EOF without an errno. Invalid certificates,
    // denied proxy credentials and invalid release data are terminal errors.
    if (retryableTransport.has(error.code) || error.message === 'Proxy connection ended before receiving CONNECT response') throw transient();
    throw error;
  } finally {
    clearTimeout(connectTimer);
    clearInterval(speedTimer);
    signal.removeEventListener('abort', stop);
    response?.destroy();
    attempt.abort();
    agent?.destroy();
  }
}

function metadata(context, relative, limit) {
  const { signal, report, retryBaseMs } = context;
  return retry(signal, report, () => ({ phase: 'metadata' }), async () => {
    const chunks = [];
    let length = 0;
    for await (const chunk of requestChunks(context, relative, 0, response => {
      if (Number(response.headers['content-length']) > limit) throw integrityFailure();
    })) {
      length += chunk.length;
      if (length > limit) throw integrityFailure();
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString('utf8');
  }, retryBaseMs);
}

async function releaseFor(context, target) {
  const version = (await metadata(context, 'latest', 256)).trim();
  if (version.length > 80 || !VERSION.test(version)) throw integrityFailure();
  const json = await metadata(context, `${version}/manifest.json`, 128 * 1024);
  let manifest;
  try { manifest = JSON.parse(json); }
  catch { throw integrityFailure(); }
  const entry = manifest?.platforms?.[target];
  if (manifest?.version !== version || entry?.binary !== 'claude' || !/^[a-f0-9]{64}$/.test(entry?.checksum)
    || !Number.isSafeInteger(entry.size) || entry.size <= 0 || entry.size > MAX_BINARY) throw integrityFailure();
  return { version, size: entry.size, checksum: entry.checksum };
}

async function checkDirectory(directory) {
  const info = await lstat(directory);
  if (!info.isDirectory() || info.mode & 0o022 || (process.getuid && info.uid !== process.getuid())
    || await realpath(directory) !== directory) throw downloadFailure();
}

const createFlags = constants.O_RDWR | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);
async function openPartial(filename) {
  try { return await open(filename, createFlags, 0o600); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  const before = await lstat(filename);
  if (!before.isFile() || before.nlink !== 1 || (before.mode & 0o777) !== 0o600
    || (process.getuid && before.uid !== process.getuid())) throw downloadFailure();
  const file = await open(filename, constants.O_RDWR | (constants.O_NOFOLLOW ?? 0) | constants.O_NONBLOCK);
  try {
    const current = await file.stat();
    if (current.dev !== before.dev || current.ino !== before.ino || current.nlink !== 1) throw downloadFailure();
    return file;
  } catch (error) { await file.close(); throw error; }
}

async function removeOwned(filename, owned) {
  const current = await lstat(filename).catch(error => {
    if (error.code !== 'ENOENT') throw error;
  });
  if (current?.isFile() && current.dev === owned.dev && current.ino === owned.ino) await rm(filename);
}

async function writeChunk(file, chunk, position) {
  let offset = 0;
  while (offset < chunk.length) {
    const { bytesWritten } = await file.write(chunk, offset, chunk.length - offset, position + offset);
    if (!bytesWritten) throw downloadFailure();
    offset += bytesWritten;
  }
}

// Read back exactly the bytes being verified, including a previous launch's
// prefix. Never publish a previously opened cache inode as an executable.
async function verifiedBytes(file, stage, release, signal) {
  const hash = createHash('sha256');
  let length = 0;
  for await (const chunk of file.createReadStream({ start: 0, autoClose: false })) {
    signal.throwIfAborted();
    if (length + chunk.length > release.size) throw integrityFailure();
    hash.update(chunk);
    if (file !== stage) await writeChunk(stage, chunk, length);
    length += chunk.length;
  }
  return length === release.size && hash.digest('hex') === release.checksum;
}

async function downloadBinary(context, relative, file, stage, release) {
  const { signal, report, retryBaseMs } = context;
  const { version, size } = release;
  let receivedBytes = (await file.stat()).size;
  const progress = () => ({ phase: 'downloading', version, receivedBytes, totalBytes: size });
  async function restart() {
    await file.truncate(0);
    if (file !== stage) await stage.truncate(0);
    receivedBytes = 0;
  }
  if (receivedBytes > size) await restart();
  await retry(signal, report, progress, async () => {
    let resumed = receivedBytes > 0;
    if (receivedBytes < size) {
      let lastProgress = 0;
      const checkHeaders = async response => {
        if (response.statusCode === 416) {
          await restart();
          throw transient();
        }
        if (response.statusCode === 206) {
          // An open-ended range must return exactly the requested suffix.
          if (response.headers['content-range'] !== `bytes ${receivedBytes}-${size - 1}/${size}`) throw integrityFailure();
        } else if (resumed) {
          // The server ignored Range. Use this full response from byte zero.
          await restart();
          resumed = false;
          report(progress());
        }
        const length = response.headers['content-length'];
        if (length !== undefined && (!/^\d+$/.test(length) || Number(length) !== size - receivedBytes)) throw integrityFailure();
      };
      for await (const chunk of requestChunks(context, relative, receivedBytes, checkHeaders)) {
        signal.throwIfAborted();
        if (receivedBytes + chunk.length > size) throw integrityFailure();
        await writeChunk(file, chunk, receivedBytes);
        receivedBytes += chunk.length;
        if (Date.now() - lastProgress >= 250 || receivedBytes === size) {
          lastProgress = Date.now();
          report(progress());
        }
      }
    }
    signal.throwIfAborted();
    if (receivedBytes !== size) throw integrityFailure();
    if (!await verifiedBytes(file, stage, release, signal)) {
      if (!resumed) throw integrityFailure();
      // A stale or damaged prefix can only be repaired by a full re-fetch.
      await restart();
      throw transient();
    }
  }, retryBaseMs);
}

/** Trusted native test seams only. No endpoint/TLS options are accepted by IPC. */
export function createClaudeNativeDownloader({ baseURL = CLAUDE_RELEASE_BASE, tlsOptions = {}, verifySignature = verifyMacSignature,
  deadlineMs, connectTimeoutMs = 15_000, slowWindowMs = 30_000, retryBaseMs = 2000 } = {}) {
  const base = new URL(baseURL);
  if (base.protocol !== 'https:' || base.username || base.password || base.search || base.hash || !base.pathname.endsWith('/')) throw downloadFailure();
  return async function download({ destination, resumeDirectory, proxyUrl, signal, onProgress, platform = process.platform, arch = process.arch }) {
    if (platform !== 'darwin' || !['arm64', 'x64'].includes(arch)) throw failure('CLAUDE_CODE_PLATFORM_UNSUPPORTED');
    abort(signal);
    const controller = new AbortController();
    const cancelled = () => controller.abort(failure('CLAUDE_CODE_DOWNLOAD_CANCELLED'));
    signal?.addEventListener('abort', cancelled, { once: true });
    // Only test harnesses supply a whole-job deadline. Slow downloads have no time limit.
    const deadline = deadlineMs && setTimeout(() => controller.abort(failure('CLAUDE_CODE_DOWNLOAD_TIMEOUT')), deadlineMs);
    const report = update => { try { onProgress?.(update); } catch { /* Progress is informational. */ } };
    const context = { signal: controller.signal, proxyUrl, base, tlsOptions, connectTimeoutMs, slowWindowMs, retryBaseMs, report };
    let stage, owned, partial, partialInfo, cachePath, complete = false;
    try {
      if (typeof destination !== 'string' || !path.isAbsolute(destination) || /[\0\r\n]/.test(destination)) throw downloadFailure();
      const parent = path.dirname(destination);
      await checkDirectory(parent);
      const target = `${platform}-${arch}`;
      const release = await releaseFor(context, target);
      context.signal.throwIfAborted();
      stage = await open(destination, createFlags, 0o600);
      owned = await stage.stat();
      if (resumeDirectory) {
        if (resumeDirectory !== path.dirname(parent)) throw downloadFailure();
        await checkDirectory(resumeDirectory);
        cachePath = path.join(resumeDirectory, `.envara-${target}-${release.checksum}.part`);
        partial = await openPartial(cachePath);
        partialInfo = await partial.stat();
      }
      await downloadBinary(context, `${release.version}/${target}/claude`, partial ?? stage, stage, release);
      await stage.sync();
      await stage.close();
      stage = null;
      context.signal.throwIfAborted();
      report({ phase: 'verifying', version: release.version, receivedBytes: release.size, totalBytes: release.size });
      await verifySignature(destination, { signal: context.signal });
      context.signal.throwIfAborted();
      complete = true;
      return release;
    } catch (error) {
      context.signal.throwIfAborted();
      if (error.code?.startsWith('CLAUDE_CODE_')) throw error;
      throw downloadFailure();
    } finally {
      clearTimeout(deadline);
      signal?.removeEventListener('abort', cancelled);
      await stage?.close();
      await partial?.close();
      if (!complete && owned) await removeOwned(destination, owned);
      if (partialInfo && (complete || !controller.signal.aborted)) await removeOwned(cachePath, partialInfo);
    }
  };
}

export const downloadClaudeNative = createClaudeNativeDownloader();
