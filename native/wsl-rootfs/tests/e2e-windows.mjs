// Windows acceptance for the WSL terminal fence, with the real modules:
// WslDistro imports the rootfs, WslEnvironmentManager runs the environment,
// TerminalWslFence builds the launch, node-pty (ConPTY) runs it.
//   node e2e-windows.mjs <repo-root> <rootfs.tar.gz> <manifest.json> <route-port> <work-folder> [<checkout-with-node-pty>]
// The route port is a local HTTP proxy (e.g. the user's own client, for this test only).
// Uses a separate distro name and unregisters it at the end.
import { createRequire } from 'node:module';
import { mkdirSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const keep = process.argv.includes('--keep');
const withClaude = process.argv.includes('--claude');
const [repo, rootfsPath, manifestPath, routePortText, workFolder, ptyBase] = process.argv.slice(2).filter(arg => !['--keep', '--claude'].includes(arg));
const load = rel => import(pathToFileURL(path.join(repo, rel)).href);
const { WslDistro } = await load('electron/wsl-distro.mjs');
const { WslEnvironmentManager } = await load('electron/wsl-environment.mjs');
const { TerminalWslFence } = await load('electron/terminal-wsl-fence.mjs');
// node-pty comes from an installed Envara checkout (6th argument) when the modules are a bare copy.
const pty = createRequire(path.join(ptyBase || repo, 'package.json'))('node-pty');
const routePort = Number(routePortText);
let failures = 0;
const check = (label, ok, detail = '') => { if (!ok) failures++; console.log(`${ok ? 'PASS' : 'FAIL'} ${label}${detail ? ` -- ${detail}` : ''}`); };
const sleep = ms => new Promise(r => setTimeout(r, ms));

const distro = new WslDistro({ name: 'EnvaraE2E', installDir: path.join(os.tmpdir(), 'envara-e2e-distro'), rootfsPath, manifestPath });
const { WslBrowserSessions } = await load('electron/wsl-browser-channel.mjs');
const browserSessions = new WslBrowserSessions();
const environments = new WslEnvironmentManager({ distro, services: { browser: browserSessions.service() } });
const fence = new TerminalWslFence({ distro, environments, browserSessions, tempDir: path.join(path.dirname(workFolder), 'e2e-staging') });

/** A terminal: run commands, read back their output between markers. */
async function terminal(cwd, claude = null) {
  const launch = await fence.wrap(null, { routePort, endpoint: `http://127.0.0.1:${routePort}`, profileId: 'e2e-profile', cwd, timezone: 'Asia/Tokyo', claude,
    onFailure: error => console.log('environment failure:', error.code, error.message) });
  const p = pty.spawn(launch.executable, launch.args, { name: 'xterm-256color', cols: 160, rows: 40, cwd, env: launch.environment, useConpty: true });
  let out = ''; p.onData(d => { out += d; });
  let n = 0;
  const run = async (command, ms = 30000) => {
    const tag = `__E2E_${++n}__`;
    const start = out.length;
    p.write(`${command}; echo ${tag.slice(0, 4)}""${tag.slice(4)}\r`);
    const t = Date.now();
    while (Date.now() - t < ms) {
      const i = out.indexOf(tag, start);
      if (i >= 0) return out.slice(start, i).replace(/\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\r/g, '').split('\n').slice(1).join('\n').trim();
      await sleep(100);
    }
    return `TIMEOUT; screen: ${out.slice(-400)}`;
  };
  await sleep(1500);
  const screen = () => out.replace(/\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\r/g, '');
  return { run, close: async () => { p.kill(); await sleep(500); await launch.release(); }, launch, write: data => p.write(data), screen };
}

try {
  const before = await fence.status();
  check('status is read-only and sees WSL and the bundled rootfs', before.wsl && before.bundled, JSON.stringify(before));
  if (!before.installed) { const t = Date.now(); await fence.setup(); console.log(`set up in ${((Date.now() - t) / 1000).toFixed(1)} s`); }
  check('distro verified (envctl version matches the manifest)', await fence.available());

  const t0 = Date.now();
  const a = await terminal(workFolder);
  console.log(`first terminal ready in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
  const id = await a.run('echo keep > ~/keep.txt; id -un; id -u; echo HOME=$HOME; pwd');
  check('shell runs as the environment uid (>= 2001), not root', /^env-[0-9a-f]{16}\n(\d+)/.test(id) && Number(/\n(\d+)/.exec(id)[1]) >= 2001, id.replace(/\n/g, ' | '));
  check('starts in the chosen Windows folder (drvfs inside the environment)', /\n\/work\/[0-9a-f]{16}$/.test(id));
  const files = await a.run('ls -A | head -5; touch envara-e2e-write.txt && echo wrote');
  check('chosen folder is readable and writable', /wrote/.test(files), files.replace(/\n/g, ' | '));
  const tz = await a.run('date +%Z; echo $TZ');
  check('time zone is the environment\'s', /JST/.test(tz) && /Asia\/Tokyo/.test(tz), tz.replace(/\n/g, ' '));
  const ip = await a.run('curl -sS -m 20 https://api.ipify.org 2>&1; echo; curl -sS -m 20 -o /dev/null -w "%{http_code} %{remote_ip}" https://www.cloudflare.com/cdn-cgi/trace 2>&1; echo');
  check('HTTPS leaves through the route', /^\d+\.\d+\.\d+\.\d+$/m.test(ip), ip);
  const dns = await a.run('getent hosts example.com | head -1');
  check('names resolve to fake-ip only (no DNS leaves the namespace)', /^198\.18\./.test(dns), dns);
  // OpenDNS answers DNS on UDP 443 (checked from the host's own distro): a
  // reply means UDP got out, as QUIC would. Port 53 would prove nothing:
  // Mihomo hijacks DNS and answers it itself.
  const query = '\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01';
  const udp = await a.run(`timeout 6 bash -c 'exec 3<>/dev/udp/208.67.222.222/443; printf "${query}" >&3; head -c 12 <&3 | wc -c' 2>&1; echo "rc=$?"`);
  check('UDP has no way out (a DNS query to UDP 443 gets no answer)', !/^12$/m.test(udp) && /rc=\d+/.test(udp), udp.replace(/\n/g, ' | '));
  const win = await a.run('echo "mnt=[$(ls -A /mnt | grep -v "^wsl$" | tr "\\n" " ")] wsl=[$(ls -A /mnt/wsl | tr "\\n" " ")] run/WSL=[$(ls -A /run/WSL)] usr/lib/wsl=[$(ls -A /usr/lib/wsl)] x11=[$(ls -A /tmp/.X11-unix 2>/dev/null)]"; grep -cE " (9p|drvfs) " /proc/self/mounts');
  check('no Windows drives, interop socket, WSLg or cross-distro share inside; one drvfs mount (the folder)',
    /^mnt=\[\] wsl=\[resolv\.conf \] run\/WSL=\[\] usr\/lib\/wsl=\[\] x11=\[\]\n1$/.test(win), win.replace(/\n/g, ' | '));
  const exe = await a.run('ls /mnt/c/Windows/System32/cmd.exe 2>&1; command -v cmd.exe powershell.exe || echo no-windows-programs');
  check('Windows programs are not reachable', /no-windows-programs/.test(exe), exe.replace(/\n/g, ' | '));
  const procs = await a.run('ps -eo user,comm | grep -vc "^env-"');
  check('only the environment\'s own processes are visible', procs.trim() === '1', `non-env lines: ${procs}`);
  const root = await a.run('command -v sudo || echo no-sudo; su -c true </dev/null 2>&1 | tail -1; cat /etc/shadow 2>&1 | head -1; echo "state=[$(ls -A /var/lib/envara /run/envara /etc/envara 2>&1 | tr -d "\\n")]"');
  check('no way to root or to other environments\' state', /no-sudo/.test(root) && /Authentication failure/.test(root) && /shadow: Permission denied/.test(root)
    && /state=\[(?:\/(?:etc|run|var\/lib)\/envara:){3}\]/.test(root), root.replace(/\n/g, ' | '));

  const b = await terminal(workFolder);
  const second = await b.run('ls /tmp; echo $((1+1))');
  await a.run('echo shared > /tmp/e2e-shared');
  const seen = await b.run('cat /tmp/e2e-shared');
  check('a second terminal joins the same environment', seen === 'shared', `${second} / ${seen}`);
  check('both terminals share one serve process', environments.running().length === 1 && environments.running()[0].leases === 2, JSON.stringify(environments.running()));

  const cjk = path.join(path.dirname(workFolder), 'Envara 测试 目录');
  mkdirSync(cjk, { recursive: true }); writeFileSync(path.join(cjk, '文件.txt'), 'ok');
  const c = await terminal(cjk);
  const cjkOut = await c.run('pwd; cat 文件.txt');
  check('a folder with spaces and CJK opens', /ok$/.test(cjkOut), cjkOut.replace(/\n/g, ' | '));
  await c.close();

  await a.run('nohup sleep 1000 >/dev/null 2>&1 & setsid sleep 1000 & echo started');
  await a.close(); await b.close();
  await sleep(1000);
  check('closing the last terminal stops the environment', environments.running().length === 0);
  const left = await distro.run(['-d', distro.name, '-u', 'root', '--exec', '/bin/sh', '-c', 'ip netns list; pgrep -c -f "[s]leep 1000" || true; pgrep -c -f "[/]opt/envara/mihomo" || true; ls /run/envara']);
  const lines = left.stdout.toString().trim();
  check('nothing of the environment is left (namespace, background processes, Mihomo)', /^0\n0$/.test(lines), lines.replace(/\n/g, ' | '));

  if (withClaude) {
    // Claude Code: the official linux-x64 build through the route, installed as
    // the environment's own; a session with a login profile and strict privacy.
    const ti = Date.now();
    const installed = await fence.installClaude({ profileId: 'e2e-profile', proxyUrl: `http://127.0.0.1:${routePort}` });
    check('Claude Code installs from the official download into the environment', installed.installed && /^\d+\.\d+\.\d+/.test(installed.version), `${installed.version} in ${((Date.now() - ti) / 1000).toFixed(1)} s`);
    const reused = Date.now();
    await fence.installClaude({ profileId: 'e2e-profile', proxyUrl: `http://127.0.0.1:${routePort}` });
    check('an existing installation is reused', Date.now() - reused < 15000, `${Date.now() - reused} ms`);
    // A stand-in for the session's browser broker: answers MCP like it, nothing more.
    const brokerCalls = [];
    const browser = fence.registerBrowser(async request => {
      brokerCalls.push(request.method);
      if (request.method === 'initialize') return { jsonrpc: '2.0', id: request.id, result: { protocolVersion: request.params?.protocolVersion ?? '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'envara-browser', version: '1.0.0' } } };
      if (request.method === 'tools/list') return { jsonrpc: '2.0', id: request.id, result: { tools: [{ name: 'browser_status', description: 'e2e', inputSchema: { type: 'object', properties: {} } }] } };
      if (!Object.hasOwn(request, 'id')) return null;
      return { jsonrpc: '2.0', id: request.id, result: { pong: request.method } };
    });
    const c = await terminal(workFolder, { accountId: 'work', privacy: 'strict', browserToken: browser.token });
    const env = await c.run('command -v claude; echo "$CLAUDE_CONFIG_DIR|$DISABLE_TELEMETRY|$DO_NOT_TRACK|$CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC|$DISABLE_AUTOUPDATER"; ls -ld "$CLAUDE_CONFIG_DIR" | cut -c1-10; claude --version', 60000);
    check('the session runs Envara\'s wrapper with the profile\'s config and strict privacy', /^\/opt\/envara\/bin\/claude\n\/home\/env\/\.envara\/claude\/work\|1\|1\|1\|1\ndrwx------\n.*Claude Code/m.test(env), env.replace(/\n/g, ' | '));
    const sock = await c.run('ls -ln /run/envara-public/ | tail -n +2; id -u');
    check('the browser socket is inside the environment, owned by its uid', /^s.* 2001 +2001 .*browser\.sock\n2001$/m.test(sock), sock.replace(/\n/g, ' | '));
    const ping = await c.run(`printf '%s\\n' '{"jsonrpc":"2.0","id":7,"method":"ping"}' | timeout 20 /opt/envara/envara-wsl-agent connect /run/envara-public/browser.sock`);
    check('a message through connect reaches the session\'s broker and its answer comes back', /"id":7,"result":\{"pong":"ping"\}/.test(ping), ping);
    const wrong = await c.run(`printf '%s\\n' '{"jsonrpc":"2.0","id":8,"method":"ping"}' | ENVARA_BROWSER_TOKEN=${'0'.repeat(64)} timeout 20 /opt/envara/envara-wsl-agent connect /run/envara-public/browser.sock; echo "rc=$?"`);
    check('a wrong token gets nothing back', /^rc=0$/m.test(wrong) && !/"id":8/.test(wrong), wrong.replace(/\n/g, ' | '));
    // Signed out, `claude -p` still starts its MCP servers before refusing to
    // answer: the broker must see Claude's whole MCP handshake. (`claude mcp
    // list` shows only saved servers, not those given with --mcp-config.)
    const printed = await c.run('timeout 90 claude -p hi 2>&1 | tail -2', 120000);
    check('claude starts the browser MCP and completes its handshake through the channel', brokerCalls.includes('initialize') && brokerCalls.includes('tools/list'),
      `${printed.replace(/\n/g, ' | ')} | broker saw ${[...new Set(brokerCalls)].join(',')}`);
    c.write('claude\r');
    let seen = '';
    for (let i = 0; i < 60 && !/claude\.ai\/oauth|Paste code|theme|Choose the text style|Select login method/i.test(seen); i++) { await sleep(1000); seen = c.screen().slice(-3000); }
    check('claude starts and reaches its first-run / sign-in screen through the isolated network', /claude\.ai\/oauth|Paste code|theme|text style|login method/i.test(seen), seen.split('\n').filter(Boolean).slice(-4).join(' | ').slice(0, 300));
    c.write('\x03'); await sleep(500); c.write('\x03'); await sleep(1000);
    await c.close();
    browser.revoke();
    await sleep(1000);
    const has = async () => (await distro.run(['-d', distro.name, '-u', 'root', '--exec', '/bin/sh', '-c', `ls -d /var/lib/envara/*/home/.envara/claude/work 2>/dev/null | wc -l`])).stdout.toString().trim();
    const before = await has();
    await fence.removeClaudeAccount('e2e-profile', 'work');
    check('deleting a login profile removes its config in the environment', before === '1' && await has() === '0', `${before} -> ${await has()}`);
  }

  // Components left by an older Envara: terminals are refused until the
  // explicit update, which replaces Envara's files and keeps the homes.
  await distro.run(['-d', distro.name, '-u', 'root', '--exec', '/bin/sh', '-c',
    "sed -i 's/^VERSION=[0-9]*$/VERSION=1/; s/^  purge) .*$/  purge) die \\\"no purge in this version\\\" ;;/' /opt/envara/envctl && echo '# older' > /etc/profile.d/envara.sh"]);
  fence.verified = false;
  const old = await fence.status();
  check('components from an older Envara are reported outdated', old.installed && old.outdated, JSON.stringify(old));
  const refused = await fence.available().then(() => 'started', error => error.code);
  check('an outdated distro refuses terminals (no unfenced fallback)', refused === 'WSL_DISTRO_OUTDATED', refused);
  const tu = Date.now();
  const updated = await fence.update();
  check('the update brings Envara\'s files back in line', updated.installed && !updated.outdated, `${((Date.now() - tu) / 1000).toFixed(1)} s`);
  const again = await terminal(workFolder);
  const kept = await again.run('cat ~/keep.txt; id -u');
  check('the home and uid survive the update', /^keep\n2001$/.test(kept), kept.replace(/\n/g, ' | '));
  await again.close();
  await sleep(1000);

  // Deleting the environment deletes its Linux home (sign-ins) and account.
  const name = (await import(pathToFileURL(path.join(repo, 'electron/wsl-environment.mjs')).href)).wslEnvironmentName('e2e-profile');
  const has = async () => (await distro.run(['-d', distro.name, '-u', 'root', '--exec', '/bin/sh', '-c', `ls -d /var/lib/envara/${name} 2>/dev/null; getent passwd env-${name}`])).stdout.toString().trim();
  check('the environment keeps its home and account between terminals', (await has()).split('\n').length === 2);
  check('purge deletes them', await fence.purge('e2e-profile') === true && await has() === '');
} catch (error) {
  failures++; console.log('FAIL', error.code ?? '', error.message);
} finally {
  await environments.close().catch(() => {});
  if (!keep) await distro.unregister().catch(error => console.log('unregister:', error.message));
  console.log(failures ? `${failures} failure(s)` : 'all checks passed');
  process.exit(failures ? 1 : 0);
}
