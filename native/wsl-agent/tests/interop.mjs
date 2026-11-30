// Interop check: the Envara host end (electron/wsl-channel.mjs) drives the Go
// agent over a container's stdio, as it drives wsl.exe on Windows.
//   node native/wsl-agent/tests/interop.mjs <agent-binary-dir> <image>
//   node native/wsl-agent/tests/interop.mjs --wsl <distro> <agent-dir-inside-distro>   (on Windows)
// The image or distro needs python3; the binary is a linux build of cmd/envara-wsl-agent.
import { spawn, spawnSync } from 'node:child_process';
import net from 'node:net';
import fs from 'node:fs';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { createWslChannel, encodeFrame, FRAME } from '../../../electron/wsl-channel.mjs';

const args = process.argv.slice(2);
const wsl = args[0] === '--wsl' ? args[1] : null;
const [binDir, image] = wsl ? [args[2], null] : args;
if (!binDir || !(wsl || image)) { console.error('usage: interop.mjs <agent-binary-dir> <image> | --wsl <distro> <agent-dir>'); process.exit(64); }
const name = `envara-agent-interop-${process.pid}`;
const D = '/run/envara-test';
const WSL = 'C:\\Windows\\System32\\wsl.exe';
// wsl.exe hands its command line to a shell inside the distro: keep these free of $ and quotes.
const inside = cmd => wsl ? [WSL, ['-d', wsl, '-u', 'root', '--', ...cmd]] : ['docker', ['exec', '-i', name, ...cmd]];
const listen = async onSocket => { const s = net.createServer({ allowHalfOpen: true }, onSocket); s.listen(0, '127.0.0.1'); await once(s, 'listening'); return s; };
const echoServer = await listen(s => s.pipe(s));
const stuck = [];
const slowServer = await listen(s => { s.pause(); stuck.push(s); });
const to = server => async () => { const s = net.connect({ port: server.address().port, host: '127.0.0.1', allowHalfOpen: true }); await once(s, 'connect'); return s; };

function startAgent() {
  // The socket directory is created by its owner (Envara, mode 0700); the agent never creates it.
  const run = `rm -rf ${D} && mkdir -m 700 ${D} && exec ${wsl ? binDir : '/agent'}/envara-wsl-agent -service echo=${D}/echo.sock -service slow=${D}/slow.sock -service nope=${D}/nope.sock`;
  return wsl
    ? spawn(WSL, ['-d', wsl, '-u', 'root', '--', 'sh', '-c', run], { stdio: ['pipe', 'pipe', 'inherit'], windowsHide: true })
    : spawn('docker', ['run', '-i', '--rm', '--name', name, '-v', `${binDir}:/agent:ro`, image, 'sh', '-c', run], { stdio: ['pipe', 'pipe', 'inherit'] });
}
const exited = child => new Promise(r => child.on('exit', code => r(code)));
const waitFor = async (fn, ms = 20000) => { const t = Date.now(); while (Date.now() - t < ms) { if (await fn()) return true; await new Promise(r => setTimeout(r, 200)); } return false; };
const exec = (...cmd) => { const [file, a] = inside(cmd); return spawnSync(file, a, { encoding: 'utf8', windowsHide: true }); };
let failures = 0;
if (wsl) console.log('kernel', exec('uname', '-r').stdout.trim());
const check = (label, ok, detail = '') => { if (!ok) failures++; console.log(`${ok ? 'PASS' : 'FAIL'} ${label}${detail ? ` (${detail})` : ''}`); };

// 1. Normal operation, then the host closes the pipe: the agent exits 0 and removes its sockets.
{
  const child = startAgent(), code = exited(child);
  const host = createWslChannel({ role: 'host', input: child.stdout, output: child.stdin, services: { echo: to(echoServer), slow: to(slowServer) } });
  check('HELLO exchanged', await waitFor(() => host.snapshot().ready));
  await waitFor(() => exec('test', '-S', `${D}/nope.sock`).status === 0);
  const client = fs.readFileSync(fileURLToPath(new URL('./interop-client.py', import.meta.url)));
  // Asynchronous on purpose: the host end of the channel runs on this event loop.
  const run = await new Promise(resolve => {
    const [file, a] = inside(['python3', '-']);
    const p = spawn(file, a, { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true });
    let stdout = '', stderr = ''; p.stdout.on('data', d => { stdout += d; }); p.stderr.on('data', d => { stderr += d; });
    const timer = setTimeout(() => p.kill(), 120000);
    p.on('exit', status => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
    p.stdin.end(client);
  });
  process.stdout.write(run.stdout ?? ''); if (run.stderr) process.stdout.write(run.stderr);
  check('client ran', run.status === 0 && /PASS/.test(run.stdout ?? ''), `status ${run.status} ${run.error?.message ?? ''}`);
  failures += (run.stdout.match(/^FAIL/mg) || []).length;
  for (const s of stuck) s.destroy();
  const left = exec('sh', '-c', `ls ${D}`).stdout.trim();
  host.close();
  check('agent exits 0 when the host closes the channel', await code === 0, `left before close: ${left.split('\n').join(' ')}`);
}

// 2. A frame outside the contract: the agent ends the channel (exit 2) on its own.
{
  const child = startAgent(), code = exited(child);
  child.stdout.resume();
  child.stdin.write(encodeFrame(FRAME.HELLO, 0, Buffer.from('envara-wsl-channel/1')));
  child.stdin.write(encodeFrame(FRAME.OPEN, 2, Buffer.from('echo')));
  const result = await Promise.race([code, new Promise(r => setTimeout(() => r('timeout'), 20000))]);
  check('agent ends the channel on a host OPEN (exit 2)', result === 2, `exit ${result}`);
  if (result === 'timeout') wsl ? exec('pkill', '-f', 'envara-wsl-agent') : spawnSync('docker', ['kill', name]);
}

echoServer.close(); slowServer.close();
console.log(failures ? `${failures} failure(s)` : 'all interop checks passed');
process.exit(failures ? 1 : 0);
