import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WSL_ROOTFS, assertLinuxAmd64Executable, builderDockerArgs, parsePackageList, prepareWslRootfs,
  snapshotMirror, sourceDateEpoch } from '../scripts/prepare-wsl-rootfs.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function elf({ machine = 0x3e, cls = 2 } = {}) {
  const b = Buffer.alloc(128);
  b.writeUInt32BE(0x7f454c46, 0); b[4] = cls; b[5] = 1; b.writeUInt16LE(machine, 18);
  return b;
}

test('the rootfs is pinned to an immutable Debian snapshot', () => {
  assert.match(WSL_ROOTFS.releaseSha256, /^[a-f0-9]{64}$/);
  assert.match(WSL_ROOTFS.inReleaseSha256, /^[a-f0-9]{64}$/);
  assert.equal(snapshotMirror(), `https://snapshot.debian.org/archive/debian/${WSL_ROOTFS.snapshot}/`);
  assert.equal(sourceDateEpoch('20261125T000000Z'), Date.UTC(2026, 10, 25) / 1000);
  assert.throws(() => snapshotMirror('latest'), /snapshot/);
  assert.throws(() => sourceDateEpoch('2026-11-25'), /snapshot/);
  assert.ok(Object.isFrozen(WSL_ROOTFS) && Object.isFrozen(WSL_ROOTFS.packages));
  assert.deepEqual([...WSL_ROOTFS.packages].sort(), [...WSL_ROOTFS.packages]);
});

test('wsl.conf lets nothing from Windows into the distro', async () => {
  const conf = await readFile(path.join(REPO, 'native', 'wsl-rootfs', 'wsl.conf'), 'utf8');
  const sections = {};
  let current = null;
  for (const line of conf.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'))) {
    const s = /^\[(.+)\]$/.exec(line);
    if (s) { current = sections[s[1]] = {}; continue; }
    const [k, v] = line.split('=').map(x => x.trim());
    current[k] = v;
  }
  assert.deepEqual(sections, {
    automount: { enabled: 'false', mountFsTab: 'false' },
    interop: { enabled: 'false', appendWindowsPath: 'false' },
    boot: { systemd: 'false' },
    user: { default: 'root' },
  });
});

test('only 64-bit x86-64 Linux executables are accepted', () => {
  assert.ok(assertLinuxAmd64Executable(elf(), 'x'));
  assert.throws(() => assertLinuxAmd64Executable(elf({ machine: 0xb7 }), 'Mihomo'), /Mihomo is not a 64-bit x86-64 Linux executable/);
  assert.throws(() => assertLinuxAmd64Executable(elf({ cls: 1 }), 'x'), /not a 64-bit/);
  assert.throws(() => assertLinuxAmd64Executable(Buffer.from('MZ'.padEnd(128, '\0')), 'x'), /not a 64-bit/);
});

test('package lists keep source package and version for source distribution', () => {
  const list = parsePackageList('bash\t5.2.37-2+b5\tamd64\tbash\t5.2.37-2\nzlib1g\t1:1.3\tamd64\t\t\n');
  assert.deepEqual(list, [
    { name: 'bash', version: '5.2.37-2+b5', architecture: 'amd64', source: 'bash', sourceVersion: '5.2.37-2' },
    { name: 'zlib1g', version: '1:1.3', architecture: 'amd64', source: 'zlib1g', sourceVersion: '1:1.3' },
  ]);
  assert.throws(() => parsePackageList('broken\n'), /Unreadable/);
});

test('the builder gets the pins, read-only inputs and nothing else', () => {
  const args = builderDockerArgs({ image: 'alpine:3.21', buildScript: '/r/build-rootfs.sh', overlay: '/s/overlay', cache: '/c', out: '/s' });
  assert.deepEqual(args.slice(0, 3), ['run', '--rm', '--privileged']);
  assert.ok(args.includes('/r/build-rootfs.sh:/build/build-rootfs.sh:ro') && args.includes('/s/overlay:/overlay:ro'));
  const env = Object.fromEntries(args.flatMap((a, i) => args[i - 1] === '-e' ? [a.split(/=(.*)/s).slice(0, 2)] : []));
  assert.equal(env.ROOTFS_RELEASE_SHA256, WSL_ROOTFS.releaseSha256);
  assert.equal(env.ROOTFS_INRELEASE_SHA256, WSL_ROOTFS.inReleaseSha256);
  assert.equal(env.ROOTFS_MIRROR, snapshotMirror());
  assert.equal(env.ROOTFS_PACKAGES, WSL_ROOTFS.packages.join(','));
  assert.equal(env.SOURCE_DATE_EPOCH, String(sourceDateEpoch()));
  assert.equal(args.at(-4), 'alpine:3.21');
  assert.match(args.at(-1), /exec sh \/build\/build-rootfs\.sh$/);
});

async function fixture(t) {
  const rootDir = await mkdtemp(path.join(os.tmpdir(), 'envara-wsl-rootfs-test-'));
  t.after(() => rm(rootDir, { recursive: true, force: true }));
  for (const [rel, body] of [['third_party/proxy-core/LICENSE', 'GPL'], ['third_party/proxy-core/SOURCE.md', 'src'],
    ['native/wsl-rootfs/wsl.conf', '[interop]\nenabled = false\n'], ['native/wsl-rootfs/build-rootfs.sh', '#!/bin/sh\n'],
    ['native/wsl-rootfs/envctl', '#!/bin/sh\nVERSION=7\n'], ['native/wsl-rootfs/profile-envara.sh', 'PATH=x\n'],
    ['native/wsl-rootfs/claude-wrapper.sh', '#!/bin/sh\nexec claude\n']]) {
    await mkdir(path.dirname(path.join(rootDir, rel)), { recursive: true });
    await writeFile(path.join(rootDir, rel), body);
  }
  const agentPath = path.join(rootDir, 'agent'); await writeFile(agentPath, elf());
  const mihomoImpl = async () => ({ binary: elf(), artifact: { version: 'v1.19.32', commit: 'c', archiveName: 'm.gz', archiveSha256: 'a'.repeat(64) } });
  return { rootDir, agentPath, mihomoImpl };
}

test('prepare stages the Envara files, runs the builder and writes the manifest', async t => {
  const { rootDir, agentPath, mihomoImpl } = await fixture(t);
  let staged;
  const runImpl = async (file, args) => {
    assert.equal(file, 'docker');
    const mount = name => args.find(a => a.endsWith(`:${name}`) || a.endsWith(`:${name}:ro`)).split(':')[0];
    const overlay = mount('/overlay'), out = mount('/out');
    staged = (await readdir(path.join(overlay, 'opt', 'envara'))).sort();
    assert.equal(await readFile(path.join(overlay, 'etc', 'wsl.conf'), 'utf8'), '[interop]\nenabled = false\n');
    assert.equal(await readFile(path.join(overlay, 'etc', 'profile.d', 'envara.sh'), 'utf8'), 'PATH=x\n');
    await writeFile(path.join(out, WSL_ROOTFS.fileName), 'tar');
    await writeFile(path.join(out, 'packages.tsv'), 'bash\t5.2\tamd64\tbash\t5.2\n');
  };
  const { tarball, manifest } = await prepareWslRootfs({ rootDir, agentPath, runImpl, mihomoImpl });
  assert.deepEqual(staged, ['bin', 'envara-wsl-agent', 'envctl', 'licenses', 'mihomo']);
  assert.equal(manifest.envara.envctl.version, 7);
  assert.equal(await readFile(tarball, 'utf8'), 'tar');
  assert.equal(manifest.rootfs.bytes, 3);
  assert.equal(manifest.debian.packages[0].name, 'bash');
  assert.equal(manifest.envara.mihomo.version, 'v1.19.32');
  assert.deepEqual(JSON.parse(await readFile(tarball.replace(/\.tar\.gz$/, '.json'), 'utf8')), manifest);
  assert.deepEqual((await readdir(path.join(rootDir, 'build', 'wsl-rootfs'))).sort(), ['envara-wsl-rootfs-amd64.json', 'envara-wsl-rootfs-amd64.tar.gz']);
});

test('a wrong agent binary or a failed builder leaves no output behind', async t => {
  const { rootDir, agentPath, mihomoImpl } = await fixture(t);
  const armAgent = path.join(rootDir, 'arm-agent'); await writeFile(armAgent, elf({ machine: 0xb7 }));
  await assert.rejects(prepareWslRootfs({ rootDir, agentPath: armAgent, mihomoImpl, runImpl: async () => assert.fail('builder ran') }), /WSL agent is not/);
  await assert.rejects(prepareWslRootfs({ rootDir, agentPath, mihomoImpl, runImpl: async () => { throw new Error('docker exited with 1'); } }), /docker exited/);
  assert.deepEqual(await readdir(path.join(rootDir, 'build', 'wsl-rootfs')), []);
});
