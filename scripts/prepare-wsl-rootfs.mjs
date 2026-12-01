// Builds the Envara WSL distro rootfs (Debian slim, amd64) with the pinned
// Mihomo core and the Envara WSL agent inside, plus a manifest of everything
// in it. The Debian part runs native/wsl-rootfs/build-rootfs.sh in a
// privileged Docker builder (any Alpine image; ENVARA_WSL_ROOTFS_BUILDER).
//   node scripts/prepare-wsl-rootfs.mjs [--agent <linux-amd64 envara-wsl-agent>]
// Output: build/wsl-rootfs/envara-wsl-rootfs-amd64.tar.gz and .json.
import { createHash, randomUUID } from 'node:crypto';
import { execFile as execFileCallback, spawn } from 'node:child_process';
import { chmod, copyFile, mkdir, readFile, rename, rm, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { extractProxyCoreBinary, proxyCoreArtifacts } from './prepare-proxy-core.mjs';

const execFile = promisify(execFileCallback);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const GO_VERSION = '1.25.0';

/** Everything that decides the rootfs contents. Updating the snapshot means
 * checking its InRelease signature with current Debian keys once, then pinning
 * the digests of InRelease and of the Release it signs here. */
export const WSL_ROOTFS = Object.freeze({
  schema: 'envara.wsl-rootfs',
  schemaVersion: 1,
  arch: 'amd64',
  suite: 'trixie',
  debianVersion: '13.8',
  snapshot: '20261125T000000Z',
  inReleaseSha256: 'bfacad4ca61899ce20d4a0d439f29339f66541561b67506364efb88e27dee870',
  releaseSha256: '4a04448a82727a76452dbe2473b50f3d1f9ec5421fe7f3457b2b03b8673b1e8d',
  // On top of debootstrap minbase (which already has bash, util-linux with
  // nsenter/unshare/setpriv, and coreutils). Keep it small: each package is
  // attack surface and a source-distribution obligation.
  packages: Object.freeze(['ca-certificates', 'curl', 'git', 'iproute2', 'less', 'procps', 'socat', 'tzdata']),
  fileName: 'envara-wsl-rootfs-amd64.tar.gz',
});

export function snapshotMirror(snapshot = WSL_ROOTFS.snapshot) {
  if (!/^\d{8}T\d{6}Z$/.test(snapshot)) throw new Error('Invalid Debian snapshot timestamp.');
  return `https://snapshot.debian.org/archive/debian/${snapshot}/`;
}

/** The snapshot time is the reproducible timestamp of every file in the tar. */
export function sourceDateEpoch(snapshot = WSL_ROOTFS.snapshot) {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(snapshot);
  if (!m) throw new Error('Invalid Debian snapshot timestamp.');
  return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000;
}

/** Only a static x86-64 Linux executable may go into the amd64 rootfs. */
export function assertLinuxAmd64Executable(bytes, label) {
  const elf = bytes.length > 64 && bytes.readUInt32BE(0) === 0x7f454c46;
  if (!elf || bytes[4] !== 2 || bytes[5] !== 1 || bytes.readUInt16LE(18) !== 0x3e) {
    throw new Error(`${label} is not a 64-bit x86-64 Linux executable.`);
  }
  return bytes;
}

/** dpkg-query lines: package, version, architecture, source package, source version. */
export function parsePackageList(text) {
  return text.split('\n').filter(Boolean).map(line => {
    const [name, version, architecture, source, sourceVersion] = line.split('\t');
    if (!name || !version || !architecture) throw new Error(`Unreadable package line: ${line}`);
    return { name, version, architecture, source: source || name, sourceVersion: sourceVersion || version };
  });
}

export function builderDockerArgs({ image, buildScript, overlay, cache, out, config = WSL_ROOTFS }) {
  const env = {
    ROOTFS_ARCH: config.arch, ROOTFS_SUITE: config.suite, ROOTFS_MIRROR: snapshotMirror(config.snapshot),
    ROOTFS_INRELEASE_SHA256: config.inReleaseSha256, ROOTFS_RELEASE_SHA256: config.releaseSha256, ROOTFS_PACKAGES: config.packages.join(','),
    SOURCE_DATE_EPOCH: String(sourceDateEpoch(config.snapshot)),
    ROOTFS_CACHE: '/cache', ROOTFS_OVERLAY: '/overlay', ROOTFS_OUT: `/out/${config.fileName}`, ROOTFS_PACKAGE_LIST: '/out/packages.tsv',
  };
  // The builder's own tools come from its package manager; only their behaviour
  // (fetch, verify, unpack, pack) matters, not their versions.
  const setup = 'ok=; for i in 1 2 3 4 5; do apk add --no-cache debootstrap perl wget tar gzip >/dev/null && ok=1 && break; sleep 3; done; '
    + '[ -n "$ok" ] || { echo "[rootfs] FAILED: builder tools could not be installed" >&2; exit 1; }; exec sh /build/build-rootfs.sh';
  return ['run', '--rm', '--privileged',
    '-v', `${buildScript}:/build/build-rootfs.sh:ro`, '-v', `${overlay}:/overlay:ro`, '-v', `${cache}:/cache`, '-v', `${out}:/out`,
    ...Object.entries(env).flatMap(([k, v]) => ['-e', `${k}=${v}`]),
    image, 'sh', '-c', setup];
}

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

async function buildAgent(destination, rootDir) {
  const env = { ...process.env, GOOS: 'linux', GOARCH: 'amd64', CGO_ENABLED: '0', GOTOOLCHAIN: `go${GO_VERSION}`, GOFLAGS: '-buildvcs=false' };
  try {
    await execFile('go', ['build', '-trimpath', '-ldflags', '-s -w', '-o', destination, './cmd/envara-wsl-agent'],
      { cwd: path.join(rootDir, 'native', 'wsl-agent'), env, timeout: 600000 });
  } catch (error) {
    throw new Error(`Cannot build the WSL agent with Go ${GO_VERSION} (${error.code === 'ENOENT' ? 'go not found' : error.message.split('\n')[0]}). Install Go ${GO_VERSION} or pass --agent <linux-amd64 binary>.`);
  }
}

async function fetchMihomo(cacheDir) {
  const artifact = proxyCoreArtifacts('linux', 'x64');
  const archive = path.join(cacheDir, artifact.archiveName);
  let bytes = await readFile(archive).catch(() => null);
  if (!bytes || sha256(bytes) !== artifact.archiveSha256) {
    const { stdout } = await execFile('curl', ['--fail', '--location', '--silent', '--show-error', '--connect-timeout', '20', '--max-time', '240', artifact.url],
      { encoding: null, maxBuffer: 200 * 1024 * 1024 }).catch(() => { throw new Error(`Unable to download ${artifact.archiveName}.`); });
    bytes = stdout;
    await writeFile(archive, bytes);
  }
  const binary = assertLinuxAmd64Executable(extractProxyCoreBinary(bytes, artifact), 'Mihomo');
  return { artifact, binary };
}

function run(file, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(file, args, { stdio: ['ignore', 'inherit', 'inherit'] });
    child.on('error', reject);
    child.on('exit', code => code === 0 ? resolve() : reject(new Error(`${file} exited with ${code}`)));
  });
}

export async function prepareWslRootfs({ rootDir = ROOT, outputDir = path.join(rootDir, 'build', 'wsl-rootfs'),
  cacheDir = path.join(rootDir, '.cache', 'wsl-rootfs'), agentPath = null,
  builderImage = process.env.ENVARA_WSL_ROOTFS_BUILDER || 'alpine:3.21', runImpl = run, mihomoImpl = fetchMihomo } = {}) {
  const stage = path.join(outputDir, `.stage-${randomUUID()}`);
  const overlay = path.join(stage, 'overlay'), envara = path.join(overlay, 'opt', 'envara');
  await mkdir(path.join(envara, 'licenses', 'mihomo'), { recursive: true });
  await mkdir(path.join(overlay, 'etc', 'profile.d'), { recursive: true });
  await mkdir(path.join(cacheDir, 'debs'), { recursive: true });
  try {
    const agentFile = path.join(envara, 'envara-wsl-agent');
    if (agentPath) await copyFile(agentPath, agentFile); else await buildAgent(agentFile, rootDir);
    const agent = assertLinuxAmd64Executable(await readFile(agentFile), 'The WSL agent');
    const { artifact, binary } = await mihomoImpl(cacheDir);
    await writeFile(path.join(envara, 'mihomo'), binary);
    await chmod(agentFile, 0o755); await chmod(path.join(envara, 'mihomo'), 0o755);
    for (const name of ['LICENSE', 'SOURCE.md']) await copyFile(path.join(rootDir, 'third_party', 'proxy-core', name), path.join(envara, 'licenses', 'mihomo', name));
    await copyFile(path.join(rootDir, 'native', 'wsl-rootfs', 'wsl.conf'), path.join(overlay, 'etc', 'wsl.conf'));
    await copyFile(path.join(rootDir, 'native', 'wsl-rootfs', 'profile-envara.sh'), path.join(overlay, 'etc', 'profile.d', 'envara.sh'));
    await mkdir(path.join(envara, 'bin'), { recursive: true });
    const wrapperFile = path.join(envara, 'bin', 'claude');
    await copyFile(path.join(rootDir, 'native', 'wsl-rootfs', 'claude-wrapper.sh'), wrapperFile);
    await chmod(wrapperFile, 0o755);
    const envctlFile = path.join(envara, 'envctl');
    await copyFile(path.join(rootDir, 'native', 'wsl-rootfs', 'envctl'), envctlFile);
    await chmod(envctlFile, 0o755);
    const envctl = await readFile(envctlFile, 'utf8');
    const envctlVersion = Number(/^VERSION=(\d+)$/m.exec(envctl)?.[1]);
    if (!Number.isSafeInteger(envctlVersion)) throw new Error('envctl has no VERSION.');

    await runImpl('docker', builderDockerArgs({ image: builderImage, buildScript: path.join(rootDir, 'native', 'wsl-rootfs', 'build-rootfs.sh'),
      overlay, cache: path.join(cacheDir, 'debs'), out: stage }));

    const tarball = path.join(stage, WSL_ROOTFS.fileName);
    const packages = parsePackageList(await readFile(path.join(stage, 'packages.tsv'), 'utf8'));
    const manifest = {
      schema: WSL_ROOTFS.schema, schemaVersion: WSL_ROOTFS.schemaVersion, arch: WSL_ROOTFS.arch,
      rootfs: { file: WSL_ROOTFS.fileName, sha256: sha256(await readFile(tarball)), bytes: (await stat(tarball)).size },
      debian: { suite: WSL_ROOTFS.suite, version: WSL_ROOTFS.debianVersion, snapshot: WSL_ROOTFS.snapshot, mirror: snapshotMirror(),
        inReleaseSha256: WSL_ROOTFS.inReleaseSha256, releaseSha256: WSL_ROOTFS.releaseSha256, variant: 'minbase', extraPackages: [...WSL_ROOTFS.packages], packages,
        sources: 'Source packages for every listed version are available from the same snapshot (deb-src).' },
      envara: {
        agent: { path: '/opt/envara/envara-wsl-agent', sha256: sha256(agent), go: GO_VERSION, source: 'native/wsl-agent' },
        mihomo: { path: '/opt/envara/mihomo', version: artifact.version, commit: artifact.commit, archive: artifact.archiveName,
          archiveSha256: artifact.archiveSha256, sha256: sha256(binary), license: '/opt/envara/licenses/mihomo' },
        envctl: { path: '/opt/envara/envctl', version: envctlVersion, sha256: sha256(envctl) },
        wslConf: sha256(await readFile(path.join(overlay, 'etc', 'wsl.conf'))),
        profile: sha256(await readFile(path.join(overlay, 'etc', 'profile.d', 'envara.sh'))),
        claudeWrapper: sha256(await readFile(path.join(envara, 'bin', 'claude'))),
      },
      sourceDateEpoch: sourceDateEpoch(),
    };
    await mkdir(outputDir, { recursive: true });
    const finalTar = path.join(outputDir, WSL_ROOTFS.fileName), finalJson = finalTar.replace(/\.tar\.gz$/, '.json');
    await rename(tarball, finalTar);
    await writeFile(finalJson, `${JSON.stringify(manifest, null, 2)}\n`);
    return { tarball: finalTar, manifestPath: finalJson, manifest };
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const i = process.argv.indexOf('--agent');
  try {
    const { tarball, manifest } = await prepareWslRootfs({ agentPath: i > 0 ? path.resolve(process.argv[i + 1]) : null });
    console.log(`Prepared ${tarball} (${(manifest.rootfs.bytes / 1048576).toFixed(1)} MiB, ${manifest.debian.packages.length} packages, sha256 ${manifest.rootfs.sha256})`);
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
