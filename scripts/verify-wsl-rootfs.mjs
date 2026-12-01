// Packaging gate for the Windows installer: build/wsl-rootfs must hold a rootfs
// that matches its manifest and was built from this checkout's envctl,
// wsl.conf, profile snippet and claude wrapper. The rootfs is built with `npm run wsl:rootfs`
// on a machine with Docker and copied here; a stale or altered one is refused.
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WSL_ROOTFS } from './prepare-wsl-rootfs.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
async function fileSha256(file) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  return hash.digest('hex');
}

export async function verifyWslRootfs({ rootDir = ROOT, directory = path.join(rootDir, 'build', 'wsl-rootfs') } = {}) {
  const tarball = path.join(directory, WSL_ROOTFS.fileName), manifestPath = tarball.replace(/\.tar\.gz$/, '.json');
  let manifest;
  try { manifest = JSON.parse(await readFile(manifestPath, 'utf8')); }
  catch { throw new Error(`Missing ${path.relative(rootDir, manifestPath)}: run \`npm run wsl:rootfs\` on a machine with Docker and copy build/wsl-rootfs here.`); }
  const problems = [];
  if (manifest.schema !== WSL_ROOTFS.schema || manifest.schemaVersion !== WSL_ROOTFS.schemaVersion) problems.push('manifest schema');
  if (manifest.debian?.snapshot !== WSL_ROOTFS.snapshot || manifest.debian?.releaseSha256 !== WSL_ROOTFS.releaseSha256) problems.push('Debian snapshot pin');
  if (JSON.stringify(manifest.debian?.extraPackages) !== JSON.stringify(WSL_ROOTFS.packages)) problems.push('package list');
  const repo = name => readFile(path.join(rootDir, 'native', 'wsl-rootfs', name));
  if (manifest.envara?.envctl?.sha256 !== sha256(await repo('envctl'))) problems.push('envctl (rebuild after changing native/wsl-rootfs/envctl)');
  if (manifest.envara?.wslConf !== sha256(await repo('wsl.conf'))) problems.push('wsl.conf');
  if (manifest.envara?.profile !== sha256(await repo('profile-envara.sh'))) problems.push('profile-envara.sh');
  if (manifest.envara?.claudeWrapper !== sha256(await repo('claude-wrapper.sh'))) problems.push('claude-wrapper.sh');
  let actual = null;
  try { actual = await fileSha256(tarball); } catch { problems.push('rootfs file missing'); }
  if (actual && actual !== manifest.rootfs?.sha256) problems.push('rootfs digest');
  if (problems.length) throw new Error(`build/wsl-rootfs does not match this checkout: ${problems.join(', ')}. Rebuild it with \`npm run wsl:rootfs\`.`);
  return { tarball, sha256: actual, envctlVersion: manifest.envara.envctl.version };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const result = await verifyWslRootfs();
    console.log(`WSL rootfs verified: ${result.sha256} (envctl ${result.envctlVersion})`);
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
