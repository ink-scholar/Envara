# Windows 终端网络隔离：可行性验证与方案

状态：可行性验证（2026-11-27，Windows 11 Pro 10.0.28000 实机）。**尚未实现**，Windows 终端仍按“仅支持代理配置的命令行工具生效”显示，Claude 会话继续拒绝。

目标（2026-11-27 确认）：在 Windows 上，让 Claude Code 在独立环境中运行，全部流量走远程代理，不出现 DNS、WebRTC 等泄漏。**选定方向：WSL2 + 每个环境一个 Linux 网络命名空间 + Mihomo TUN（见第 8 节）。**

## 1. 要达到什么（对照 macOS）

macOS 用 Seatbelt 把终端整个进程树放进沙箱（`electron/terminal-network-fence.mjs`）：

1. 除 loopback 外的出站连接全部拒绝；环境自己的认证路由就在 loopback 上。
2. loopback 里再拒绝宿主常见代理客户端端口（Clash 7890/7897 等）和本地 DNS，防止绕到宿主代理。
3. 系统 DNS 解析不可用，外部域名只在路由远端解析。
4. 可选：拒绝读取设备序列号、平台 UUID。
5. SSH 私钥不可读写，只放行指定 agent。
6. 其余文件照常读写，项目和已安装工具都可用。
7. 不需要管理员，不改系统；子进程全部继承限制。

## 2. 验证的方案：AppContainer

验证程序在 `native/windows-terminal-fence/spike/`（Go，无第三方依赖）：创建一个**不带任何能力**的 AppContainer，在里面运行命令；另外可以起一个命名管道，ACL 只放行该容器的 SID。验证时用的容器、目录授权和回环豁免都已清理。

| 需求 | 结果 | 说明 |
|---|---|---|
| 1. 断开外网 | ✅ | `https://example.com`、`http://1.1.1.1` 都连不上 |
| 1. 连到环境路由（宿主 loopback） | ⚠️ 默认不行 | 容器连不上宿主进程监听的 127.0.0.1 端口；加管理员回环豁免（`CheckNetIsolation LoopbackExempt`）后能连，但见第 2 行 |
| 2. 封宿主代理端口 | ✅ 不豁免时 / ❌ 豁免后 | 不豁免时 Clash 7897 连不上；豁免后整个 loopback 放开，7897 也能连（返回 200），无法按端口细分 |
| 同一容器内的 loopback | ✅ | 容器内进程监听 127.0.0.1，同容器的另一个进程能连；**其他容器和宿主都连不上** |
| 容器 → 宿主的命名管道 | ✅ | ACL 只放行该容器 SID 的管道：本容器能双向通信，另一个容器被拒绝；**不需要管理员** |
| 3. 系统 DNS | ✅ | `[Net.Dns]` 解析失败，`nslookup` 超时 |
| 4. 设备标识 | 部分 | WMI/CIM（主板 UUID、BIOS 序列号）被拒绝；注册表 `MachineGuid` 仍可读 |
| 5. 私钥和用户文件 | ✅ | 未授权的用户文件、`Documents` 都读不到 |
| 6. 项目目录 | 需授权 | 默认不可写；用 `icacls` 给该目录加容器 SID 的修改权限后可读写 |
| 6. 常用工具 | ⚠️ 部分 | cmd、PowerShell 5.1、curl、tar、便携 node 可用；**Git for Windows / Git Bash / 所有 MSYS2 程序不可用**（MSYS2 运行时要在 `\BaseNamedObjects` 建对象，被拒绝 0xC0000022；`git.exe` 报 `open /dev/null or dup failed`）；**`NUL` 设备不可访问**（`> nul`、`2>nul` 失败） |
| 7. 不需要管理员 | ✅（按下面的架构） | 创建容器、目录授权、命名管道都不需要管理员 |

注意：验证进程是以管理员（高完整性，UAC 关闭）启动的。普通用户、开启 UAC 的机器上需要复测，文件和设备访问的结果可能不同。

## 3. 不需要管理员的架构（AppContainer + 容器内中继）

```
终端进程树（AppContainer，无网络能力）
  └─ 工具通过 HTTP_PROXY=127.0.0.1:<端口> 连接
        └─ 容器内中继（同一 AppContainer，监听 loopback）
              └─ 命名管道（ACL 只放行该容器 SID）
                    └─ Envara 主进程 → 该环境已有的认证路由 → 远端出口
```

- 每个环境一个 AppContainer（名称由环境 ID 派生），环境之间互不可达。
- 外网、系统 DNS、宿主代理端口、其他环境的容器全部不可达，不依赖防火墙规则，失败时就是断网。
- 终端需要用自己的启动器创建进程（node-pty 不支持 AppContainer 属性）：在 `CreateProcess` 时同时带上 `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` 和 `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`。

## 4. 主要障碍

1. **Git for Windows 与 MSYS2 不可用**。对开发终端来说这一条最严重，可能使 AppContainer 不适合作为默认终端。
2. **`NUL` 设备不可访问**，大量批处理和工具的输出重定向会失败。
3. 项目目录要给容器 SID 加访问权限，相当于修改用户文件的 ACL；用户级安装的工具（`%LOCALAPPDATA%\Programs` 下的 Python、Node 等）也要授权才能用。
4. 设备标识只限制了一部分（`MachineGuid` 可读）。

## 5. 交互终端复测（ConPTY）

验证程序的 `conpty` 模式通过伪控制台交互运行 `cmd.exe`（与 Envara 终端相同），同一组命令先在容器外跑一遍作对照：

| 命令 | 容器外 | AppContainer 内 |
|---|---|---|
| `echo x> nul`、`type nul` | ✅ | ❌ 拒绝访问 |
| `git --version`、`git init` | ✅ | ❌ `CreateNamedPipe failed: Permission denied` |
| Git Bash | ✅ | ❌ MSYS2 `NtCreateDirectoryObject` 0xC0000022 |
| curl 外网 | ✅ 200 | ✅ 被阻断（000） |

结论：Git 和 `NUL` 的问题与 stdio 方式无关，是 AppContainer 本身造成的。Claude Code 在 Windows 上依赖 Git for Windows 的 bash，所以 **AppContainer 不能承载 Claude 会话**。

## 6. 备选：专用本地账户（实测）

临时建了一个本地账户，以它的身份运行终端（测完已删除账户、配置文件目录和规则）：

- **兼容性**：✅ Git、Git Bash、`NUL` 都正常（就是普通用户会话）。
- **启动方式**：❌ `CreateProcessWithLogonW` 和 `LogonUser` + `CreateProcessWithTokenW` 都不接受伪控制台属性（“参数错误”），不带伪控制台时可以启动。能带伪控制台的 `CreateProcessAsUser` 需要通常只有 SYSTEM 服务才有的特权。可行的做法是先以该账户启动 Envara 自己的小助手（不带伪控制台），由助手在自己的身份下创建伪控制台和 shell，再通过限定该账户的命名管道和 Envara 交换输入输出。
- **网络**：Windows 防火墙规则（`New-NetFirewallRule -LocalUser`）在这台机器上**完全不生效**，因为它的专用和公用防火墙配置文件是关着的。基于防火墙规则的隔离会在用户关闭防火墙后悄悄失效，所以只能直接用 WFP 过滤器（不受防火墙开关影响，需要原生代码和管理员安装）。
- **DNS**：系统 DNS 解析由 Windows 的 DNS Client 服务以它自己的身份完成，按用户过滤的规则拦不到，查询的域名会走宿主网络泄漏出去。要堵住还需要额外设计。
- **本地代理端口**：Windows 防火墙不过滤 loopback；要拦宿主的 Clash 等端口，必须用 WFP 的 loopback 条件。

## 7. 结论与选项

Windows 上没有像 macOS Seatbelt 那样“不要管理员、兼容性好、一次满足全部要求”的机制：

| 方案 | 网络要求 | 兼容性 | 管理员 | 能否承载 Claude |
|---|---|---|---|---|
| 维持现状（不隔离） | ❌ 只有遵守代理变量的工具走环境网络 | ✅ | 不需要 | 否（继续拒绝） |
| AppContainer + 容器内中继 | ✅ 全部满足（设备标识部分） | ❌ 无 Git、MSYS2、`NUL` | 不需要 | 否 |
| 专用账户 + 自有 WFP 过滤器 + 账户内助手 | ⚠️ 外网和 loopback 端口可控，DNS 泄漏待解决 | ✅ | 安装时需要（建账户、WFP、凭据保管） | 有可能，工作量大 |

可选路线：

1. 维持现状，在文档和界面里写清楚。
2. 把 AppContainer 做成环境可选的“严格隔离（不含 Git）”模式，适合只跑 curl、node、PowerShell 的环境；不解决 Claude。
3. 投入“专用账户 + WFP”路线（独立设计和安装器、DNS 泄漏方案、卸载清理），这是 Windows 上运行 Claude 的前提。

## 8. 选定方案：WSL2 + 网络命名空间 + Mihomo TUN（实测）

Claude Code 官方支持 Linux。在 Envara 自己的 WSL2 发行版里，每个环境一个网络命名空间，其中只有 loopback 和一张 TUN 网卡；Mihomo 以 TUN 模式接管全部流量，转发到该环境的路由。命名空间里没有任何直连出口。

```
Envara 终端 ──wsl.exe──▶ Envara 专用发行版（关闭 Windows interop）
   命名空间（只有 lo + envtun0）
     ├─ Mihomo TUN：TCP → 路由；UDP → 拒绝；DNS → fake-ip，由远端解析
     ├─ 127.0.0.1:1080 中继 ──Unix 套接字（跨命名空间）──▶ 宿主侧路由
     └─ Claude Code、git、curl……
```

验证脚本在 `native/windows-terminal-fence/wsl-spike/`（`setup.sh` 准备 Alpine 3.24.4 + Mihomo v1.19.32，两者都校验了 SHA-256；`spike.sh` 建立命名空间并逐项测试）。测试用的发行版事后已注销。

| 检查 | 结果 |
|---|---|
| 不设任何代理变量时的出口 IP | 与路由出口一致 |
| 直接连 IP（1.1.1.1） | 仍经路由（Mihomo：`match Match using route`） |
| 直接向 8.8.8.8 发 DNS（UDP、TCP）、系统解析器 | 全部由 Mihomo 返回 fake-ip（198.18.x）；命名空间外**没有任何 53 端口报文**，测试用的唯一域名在外部抓包中出现 0 次 |
| 命名空间用过的域名（api.ipify.org、github.com、claude.ai、downloads.claude.ai、api.anthropic.com）出现在外部 DNS 中 | 0 次 |
| UDP / STUN（WebRTC 的探测方式） | 显式拒绝（`Network(udp) using REJECT`） |
| IPv6 | 不通 |
| 调用 Windows 程序（interop） | 失败，没有执行 |
| git clone | ✅ 经路由 |
| Claude Code 安装和运行 | ✅ `2.1.332 (Claude Code)`；下载与 API 都经路由 |

实测中发现的要点：

- WSL 的 `.wslconfig` 若开启“继承 Windows 代理”，会给所有 WSL 进程注入 `http_proxy=127.0.0.1:…`。命名空间里这个地址不存在，工具会直接失败（不泄漏，但不可用）。Envara 必须自己控制终端的环境变量。
- 没有显式拒绝时，Mihomo 对 HTTP 上游无法转发的 UDP 会回落到 DIRECT（因为没有路由才失败）。规则里必须写 `NETWORK,udp,REJECT`，不能依赖“没有路由”。如果节点支持 UDP，可以改为经节点转发。
- WSL2 的所有发行版共用一个虚拟机网络。命名空间可以与用户已有的发行版完全隔离，但宿主侧的中继只能绑定在 Unix 套接字上，不能监听 TCP 端口。

### 实测二：Windows 文件夹与 Windows↔发行版通道（2026-11-27，yyb）

脚本：`setup2.sh`、`files-spike.sh` + `files-inner.sh` + `bench_fs.py`、`channel-host.mjs` + `channel-agent.py` + `channel-spike.sh`、`rtt-host.mjs` + `rtt-agent.py`。测试发行版 `EnvaraSpike2`（Alpine，关闭 automount 和 interop）事后已注销。yyb 为 mirrored 网络模式。

**Windows 文件夹**：发行版关闭 automount 后没有任何 drvfs 挂载。root 在环境的网络 + 挂载命名空间里执行 `mount -t drvfs 'C:\…\work 空格 中文' /work -o metadata,uid=1000,gid=1000,umask=022`，shell 以非 root 的 `env` 账户运行。

| 检查 | 结果 |
|---|---|
| interop 关闭时挂载 drvfs（路径含空格和中文） | ✅ |
| 读 Windows 写的文件、写 UTF-8 文件后 Windows 读取 | ✅ 双向正常 |
| 可执行位（`metadata`），重新挂载后 | ✅ 755 保留，脚本可运行 |
| 挂载是否泄漏到发行版根命名空间 | 没有 |
| `env` 自己挂载 `C:\` | 拒绝（permission denied） |
| `env` 在新的用户命名空间里挂载 `C:\` | 拒绝（No such device，9p 不允许用户命名空间挂载） |
| `env` 经 `/proc/1/root` 读发行版根 | 拒绝 |
| 命名空间内的网络 | 无（文件走 9P，不经网络栈，不影响隔离） |
| inotify：Linux 侧写入 | ✅ 有事件 |
| inotify：Windows 侧写入 | ❌ 没有事件（watch 和热更新需改用轮询） |
| 大小写 | 不区分：`Case.txt` 与 `case.txt` 是同一个文件，Linux 新建的目录也一样（`case=dir` 选项未测） |
| 符号链接 | Linux 侧可用；Windows 侧看到的是 WSL 重解析点，Windows 程序不能跟随 |
| 1000 个小文件：创建 / 遍历 / git add+commit / git status | drvfs 2775 / 1396 / 7716 / 684 ms；ext4 99 / 5 / 42 / 17 ms |

结论：挂载用户选定的 Windows 文件夹可行，隔离成立，前提是 shell 不是 root。性能比 ext4 慢 30–40 倍，Windows 侧改动不触发 inotify。默认把项目放在环境家目录（ext4），Windows 文件夹作为显式选项并提示这两点。Windows 侧通过 `\\wsl.localhost\<发行版>\…` 访问家目录。

**Windows↔发行版通道**：WSL2 不支持跨 Windows/Linux 的 AF_UNIX；验证一用的是 mirrored 模式下的 Windows 回环 TCP，NAT 模式下不成立，也需要在宿主侧监听端口。改为由 Envara 主进程以管道启动 `wsl.exe -d <发行版> -- <agent>`，在它的 stdin/stdout 上做多路复用：发行版内的 agent 在 `/run/envara/*.sock` 上接受连接，以 OPEN（带套接字名）/ DATA / CLOSE 帧转给 Windows 侧，由 Windows 侧决定每个名字能连到哪里。全程不监听任何 TCP 端口，与 WSL 网络模式无关。

| 检查 | 结果 |
|---|---|
| wsl.exe 管道往返延迟（1 B–64 KB） | 中位数 0.3–0.7 ms |
| wsl.exe 管道吞吐（100 MB 往返回显） | 477 MB/s |
| 多路复用后单向吞吐（200 MB） | 164 MB/s |
| 命名空间 → Mihomo TUN → 通道 → Windows → 路由：出口 IP | 与路由一致 |
| HTTPS 延迟、8 路并发、20 MB 下载、5 MB 上传、git clone | ✅ 与直连路由相同（瓶颈在路由本身：下载 612 KB/s，直连 618 KB/s） |
| Windows 侧结束 wsl.exe 后，发行版里的进程 | 随之退出 |
| agent 的 stdin 结束（Envara 退出） | agent 退出，环境失去唯一出口，天然断网 |

同一条通道可以承载路由中继、MCP 浏览器 broker、SSH broker 和链接通道，各自用一个套接字名。验证用的多路复用没有逐流流控，一条慢流会拖住其他流；产品实现需要逐流窗口。

### 实测三：交互终端与 Claude Code 首次运行（2026-11-27，yyb）

脚本：`setup3.sh`、`ns-up.sh`、`enter.sh`、`pty-spike.mjs`。链路与产品一致：node-pty（ConPTY）→ `wsl.exe` → `ip netns exec` → `su-exec env bash --login`（uid 1000，`env -i` 后只给 Envara 指定的变量），路由经 wsl.exe stdio 通道；屏幕用 `@xterm/headless` 渲染。测试发行版 `EnvaraSpike3`。

| 检查 | 结果 |
|---|---|
| 身份、家目录、TERM、命名空间网卡 | uid 1000、`/home/env`、xterm-256color，只有 lo 和 envtun0 |
| 初始尺寸 100×30；缩放到 120×40 | `stty size`、`tput` 都跟随 |
| Ctrl-C 中断 `sleep 30` | 158 ms 回到提示符 |
| 256 色、真彩色、中文宽字符 | ✅ |
| 出口 IP | 与路由一致 |
| 读 `/root`、`/etc/shadow` | 拒绝 |
| 以 `env` 身份安装 Claude Code（经路由） | ✅ 2.1.332；Alpine 的 `/etc/profile` 会重置 PATH，冲掉 `~/.local/bin`，Envara 需要自己管理 profile |
| Claude 界面（主题选择、登录方式） | ✅ 渲染正常 |

登录的发现：

- 选“Claude 订阅账户”后，Claude 显示“Browser didn't open? Use the URL below”，给出一个短链接（`https://claude.ai/oauth/authorize?z-…`，以 OSC 8 超链接输出）和“Paste code here if prompted”输入框。
- Claude **没有尝试打开浏览器**：strace 显示没有执行 `BROWSER`、`xdg-open` 或 `powershell.exe`。设置 `DISPLAY` 或 `/run/.containerenv` 后结果相同。所以 `BROWSER` 链接通道对登录没有用处。
- Claude 在命名空间里监听 `127.0.0.1:<随机端口>` 作为本地回调，Windows 侧连接被拒（ECONNREFUSED）。二进制里有 `MANUAL_REDIRECT_URL = https://platform.claude.com/oauth/code/callback`，以及“The browser can't return the sign-in to Claude Code automatically. After you sign in, paste the code shown.”，即手动粘贴授权码的流程。
- Claude 在 WSL 下会执行 `/mnt/c/Windows/System32/reg.exe query HK{LM,CU}\SOFTWARE\Policies\ClaudeCode` 读取 Windows 策略。关闭 interop 后返回 ENOENT，所以 Windows 侧的 Claude 托管策略不会作用到环境里。

产品上的含义：Envara 终端要能点击终端里的超链接（OSC 8 和普通 URL），并在该环境的浏览器里打开。用户登录后把页面显示的授权码粘贴回终端。

**回调方式已从代码确认（2026-11-29，未用真实账户登录）**：Claude 2.1.332 每次登录同时生成两个授权地址，`djs({...u,isManual:!0})` 用 `redirect_uri=https://platform.claude.com/oauth/code/callback`，`djs({...u,isManual:!1})` 用 `http://localhost:<port>/callback`。界面上显示的是前者，后者只交给浏览器打开；如果本地回调没有收到请求，就用手动地址换取 token（`useManualRedirect:!v`）。所以在环境浏览器里打开界面上的链接后，页面会显示授权码，粘贴回终端即可，不需要把 localhost 回调转进命名空间。界面显示的短链接（`claude.ai/oauth/authorize?z-…`）用 curl 解析时没有拿到 HTTP 跳转，推测由网页脚本展开，没有再深究。

用 Windows 默认浏览器登录会把用户的真实 IP 和指纹关联到账户，违背隔离的目的，所以不做这项测试。真实账户的完整登录留到终端链接点击接入 Envara 环境浏览器之后，在 Windows 上一起验证。

### 实测四：多环境并存与环境间隔离（2026-11-29，本机 Docker）

这些都是 Linux 内核机制，与 WSL 无关，所以在本机 Docker（`--privileged`，内核 5.10.104-linuxkit arm64，Alpine 3.21）里验证。脚本在 `wsl-spike/docker/`：`Dockerfile`（测试用 arm64 Mihomo v1.19.32，sha256 `9dd862e2…`）、`envctl.sh`（环境的 up / exec / down）、`world.py`（外部世界和两条可区分的路由）、`multi-spike.sh`。2026-11-29 已在 yyb 的 WSL 内核上复核，见本节末尾。

每个环境的组成：
- 一个网络命名空间（lo + envtun0）、一个 Mihomo、一个中继，路由套接字在 `/run/envara/<env>/route.sock`（目录 700，属主 root）；
- 一个独立 uid，家目录统一挂在 `/home/env`；
- 一个常驻的“holder”进程，持有该环境的私有挂载命名空间：bind 挂载该环境自己的家目录和 `/tmp`；用 tmpfs 盖住 `/var/lib/envara`、`/run/envara` 和 `/dev/shm`；用 `hidepid=invisible` 重新挂载 `/proc`。

每个终端用 `nsenter --net --mount` 加入这两个命名空间，再降为该环境的 uid。

| 检查 | 结果 |
|---|---|
| a、b 各自的出口 | a 只经路由 A（10.9.0.1），b 只经路由 B（10.9.0.2） |
| 2×40 并发请求，按来源统计 | A 路由 40/0，B 路由 0/40，无串流 |
| UDP、直接 DNS、直连 IP | UDP 被拒，DNS 返回 fake-ip，直连 IP 也经路由；外部世界没有收到任何非 HTTP 报文 |
| 第二个终端加入环境 a | 与第一个终端共享 `/tmp` 和网络，只能看到自己的进程 |
| b 看 a 的家目录、`/tmp`、`/dev/shm`、`/var/lib/envara`、路由套接字 | 都看不到（b 的视图里全部为空） |
| b 看 a 的进程、`/proc/1/root`、cgroup.procs | 只能看到自己的 3 个进程；`/proc/1` 不可见；cgroup.procs 读到 0 个 pid |
| b 连接 a 的抽象 Unix 套接字 | 连不上（抽象套接字按网络命名空间隔离） |
| b 用非特权用户命名空间重新挂 `/proc` | 拒绝；新建 PID 命名空间后只能看到自己的进程 |
| b 新建用户 + 网络命名空间 | 只有 lo 等空接口，没有出口 |
| b 用 `nsenter` 进 a 的网络命名空间 | Operation not permitted |
| 关闭 a（`pkill -U <uid>`、停 holder、Mihomo、中继，删命名空间），之前起了 `nohup` 和 `setsid` 后台进程 | a 的进程 4 → 0；命名空间、Mihomo、中继、TUN 都清理干净；b 继续正常 |

发现：
- `/run/netns` 里的环境名称对其他环境可见（只是名称，不能进入）。产品里可以在环境的挂载命名空间里用 tmpfs 盖住它。
- su-exec 按 passwd 设置 HOME，所以每个环境的账户都要以 `/home/env` 为家目录。
- 清理按 uid 进行，`nohup` 和 `setsid` 起的进程也能清掉，所以一个 uid 只能属于一个环境。

**WSL 内核复核（2026-11-29，yyb）**：同一套脚本在 `EnvaraSpike3`（内核 6.18.58.1-microsoft-standard-WSL2 x64，Alpine，另装 procps、tcpdump、bind-tools）里以 root 运行，上表每一项结果都与 Docker 相同：路由 A 40/0、路由 B 0/40；外部世界收到 0 个非 HTTP 报文；b 看不到 a 的文件、进程和套接字；`nsenter` 被拒；关闭 a 后进程 4 → 0，b 仍正常。`/run/netns` 名称可见这一点也一样。

**通道在 wsl.exe 下运行（2026-11-29，yyb）**：Windows 上的 Node 24.22.3 运行 `native/wsl-agent/tests/interop.mjs --wsl EnvaraSpike3 /opt/envara`，主机端 `electron/wsl-channel.mjs` 经 `wsl.exe -d … -u root -- sh -c …` 的 stdio 驱动 Go agent（linux/amd64 静态构建，sha256 `e7e4e756…`）。全部通过：
- 5 MiB 来回一趟，内容一致，约 41 MB/s；
- 一条流卡住时，另一条 7 ms 内回复；卡住的流积压约 233 KB 后不再收数据；
- 20 条流并行全部正确；未知服务被拒；套接字权限 0600；
- 主机关闭通道后 agent 以 0 退出并删除套接字；收到主机发来的 OPEN 时以 2 退出。

另外发现：经 SSH 包装上传时，stdin 超过约 600 KB 会失败，agent 二进制（2.5 MB）要分块传，`wsl.exe` 也会把命令行交给发行版里的 shell 重新解析，所以参数里不能带 `$` 或引号。产品里由 Envara 自己把 agent 放进 rootfs，不受这两点影响，但用 `wsl.exe` 启动时同样要避免让参数经过 shell 展开。

### 实测五：Debian slim rootfs（2026-11-29，本机 Docker 构建，yyb 验证）

构建：`npm run wsl:rootfs`（`scripts/prepare-wsl-rootfs.mjs` 加 `native/wsl-rootfs/build-rootfs.sh`，说明见 `native/wsl-rootfs/README.md`）。
- 内容：Debian 13.8（trixie）minbase，按官方 slim 去掉文档、man 和 locale（保留 copyright），再加 `ca-certificates curl git iproute2 less procps socat`，共 130 个包；`/opt/envara/` 里放 Go agent 和固定版本的 Mihomo（linux-amd64-compatible v1.19.32，许可证和源码说明在 `/opt/envara/licenses/mihomo/`）；`/etc/wsl.conf` 与实测里用的相同（不自动挂盘、关闭 interop 和 Windows PATH、不启 systemd、默认 root）；不带 resolv.conf、hostname 和 apt 缓存。
- 可信来源：包取自 `snapshot.debian.org` 的固定时间点，`InRelease` 和它签名的 `Release` 都按 SHA-256 固定。debootstrap 用 Release 校验 Packages、用 Packages 校验每个 .deb；打包前再核对 debootstrap 实际用到的 Release（它视服务器响应从 InRelease 取出，或直接下载 Release，两种情况都实际遇到过），如果它保留了 InRelease，也一并核对。snapshot 服务器偶尔中断 TLS 连接，wget 不会重试这类错误，所以整个 debootstrap 最多重来 3 次。Alpine 3.21 自带的 Debian 密钥太旧，验证不了 trixie 的签名，所以构建机不靠 GPG；更新快照时要先用当前 Debian 密钥人工验一次 InRelease 签名，再改固定值。
- 本机 Docker Hub 和 ECR 镜像都拉不下来（EOF），所以构建机用本地已有的 Alpine 镜像（`ENVARA_WSL_ROOTFS_BUILDER`），在 arm64 Mac 上借 binfmt 模拟跑 amd64 的第二阶段。snapshot.debian.org 很慢，有一次单个文件卡住好几分钟，所以 wget 加了超时和重试，.deb 缓存在 `.cache/wsl-rootfs/debs`。
- 构建结果：87 MiB（gz），解压后约 250 MB；两次独立构建的 sha256 相同（`26a187fd…`），可复现。最大的是 Mihomo（60 MB）和 git 连带的 perl（约 100 MB）；Claude Code 依赖 git，保留。

yyb 上的验证（`wsl --import EnvaraRootfsTest`，内核 6.18）：
- 默认用户 root，PATH 里没有 Windows 路径，没有 `/mnt/c`，唯一的 9p 挂载是只读的 `/usr/lib/wsl/drivers`。
- interop：binfmt_misc 里仍登记着 `WSLInterop`（整个 WSL 虚拟机共用，Fedora 开着 interop），`/run/WSL/1_interop` 也存在，而且所有人可写。但实际运行 Windows 程序时，以 root、以 uid 1000、手动设置 `WSL_INTEROP` 三种方式，`cmd.exe /c echo > C:\Users\Public\…` 都没有在 Windows 上留下文件（日志 `UtilAcceptVsock … failed 110`，退出码却是 0）。结论：关闭 interop 后启动不了 Windows 进程。
- WSLg 仍在工作：`/mnt/wslg` 里有 X、Wayland、PulseAudio 套接字，`/tmp/.X11-unix/X0` 存在，runtime-dir 属于 uid 1000。经 WSLg 可以到达 Windows 桌面和剪贴板，所以环境的挂载命名空间要盖住它们：`envctl.sh` 的 holder 现在会卸掉 9p/drvfs，并用 tmpfs 盖住 `/run/WSL`、`/mnt/wslg`、`/usr/lib/wsl`，`/tmp` 本来就是环境自己的。环境 uid 不要用 1000。
- 测试工具（python3、tcpdump、bind9-dnsutils）用 apt 从 deb.debian.org 装上，说明 apt 源和发行版自带的密钥可用。
- 实测四的多环境脚本（改为在 Debian 上用 `useradd` 和 util-linux `setpriv` 降权）全部结果与之前相同，新增的一项也通过：环境里 `/run/WSL`、`/mnt/wslg`、`/usr/lib/wsl` 为空，没有 `/tmp/.X11-unix`，没有 9p/drvfs 挂载。外部世界只收到 1 个 IGMP 报文，来自测试用的"Windows 侧"接口（10.9.0.1，在发行版的根命名空间），不是来自环境。
- 通道互通测试全部通过（5 MiB 约 36 MB/s；卡住的流不影响其他流，6 ms）。
- 验证后已注销 `EnvaraRootfsTest`，tar 包留在 `C:\Users\Admin\envara-test\wsl-rootfs\`。

待定：发行版里的 Debian 包要随产品分发，正式发布前要决定怎样提供源码（书面承诺或附带源码包）。manifest 已列出每个二进制包对应的源码包和版本，源码都能从同一个快照取到。

### 实测六：接入终端服务（2026-11-30，yyb 端到端）

实现：
- 发行版端 `native/wsl-rootfs/envctl`（随 rootfs 放在 `/opt/envara/envctl`）：`serve NAME` 建好环境后在 stdio 上运行通道 agent，agent 结束（Envara 关管道、崩溃或杀掉 wsl.exe）就按 uid 清理整个环境；`exec NAME TZ [Windows 文件夹]` 是一个终端。说明见 `native/wsl-rootfs/README.md`。
- Windows 端：
  - `electron/wsl-distro.mjs`：检测 WSL 和发行版，按 manifest 校验后导入，检查 envctl 版本；
  - `electron/wsl-environment.mjs`：每个环境一个 `envctl serve` 进程，该环境的所有终端共用，最后一个终端关闭时停止；进程或通道意外结束时通知所有终端；
  - `electron/wsl-route.mjs`：通道里的 `route` 流只接受一个格式正确的 CONNECT，去掉客户端带的 `Proxy-Authorization`，换成该线路的凭据，所以凭据不进入发行版；
  - `electron/terminal-wsl-fence.mjs`：与 macOS 围栏相同的 `wrap` 接口，返回 `wsl.exe … --exec /opt/envara/envctl exec …`，wsl.exe 只拿到最少的环境变量，`WSLENV` 为空。
- `TerminalService`：Windows 上有本机线路且发行版已安装时，终端只在 WSL 环境里启动；环境启动失败就报错，不会退回不受控的 shell；环境中途丢失则关闭它的终端（`TERMINAL_WSL_ENVIRONMENT_LOST`）。发行版没装时保持之前的行为（不受围栏控制的 Windows shell）。界面上的网络说明有对应的 9 种语言文字。
- 首次导入和移除（同日稍后）：新建终端时，Windows 上选择了网络出口，就显示此终端会在哪里运行。已导入：「在隔离的 Linux 环境中运行」；未导入：「此终端将直接在 Windows 上运行」，并附「设置 Linux 隔离环境…」，确认说明（约 250 MB、导入到 Envara 数据目录、可随时移除）后才导入；没有 WSL 2 时提示以管理员身份运行 `wsl --install`，Envara 不替用户安装。状态检查只运行 `wsl.exe --list`，不启动 WSL、不改动任何东西。移除要再次确认，有 WSL 终端在运行时拒绝，只能从主窗口发起（单一环境的终端窗口不能删除所有环境的数据）。删除一个 Envara 环境时，`envctl purge` 删除它在发行版里的家目录（含登录）和账户。文字有 9 种语言。
- 打包：Windows 安装包带上 `build/wsl-rootfs` 里的 rootfs 和 manifest。`npm run dist:win` 先运行 `npm run wsl:verify`：rootfs 必须与 manifest 一致，而且是用当前代码的 envctl 和 wsl.conf 构建的，否则拒绝打包。rootfs 要在有 Docker 的机器上用 `npm run wsl:rootfs` 构建后拷到 Windows 构建机。
- 验收脚本增加了经 `status()`/`setup()` 的真实导入流程和 purge 检查，在 yyb 上 21 项全部通过（rootfs sha256 `6177a96d…`，envctl 2）。
- 安装包界面验收（第 6 轮，`docs/windows-test-plan.md` §4）：安装版里经界面导入、开终端、移除都按预期工作，详见测试计划。
- 升级（同日稍后）：重装新版 Envara 只替换安装目录，已导入的发行版不变。现在比较发行版里 Envara 自己的 5 个文件（envctl、agent、Mihomo、`wsl.conf`、profile 片段）和清单里的 sha256：任何一个不同就算需要更新。需要更新时终端拒绝启动（不会退回不受控的 shell），新建终端窗口显示「Linux 隔离环境需要更新」，确认后才更新。更新不依赖发行版里的旧 envctl：脚本由 Windows 侧经 `--exec /bin/sh -c` 传入，安装包里的 rootfs 经 stdin 送进去，只解出这 5 个文件和许可证到临时目录，全部按清单核对后才逐个改名替换，然后 `wsl --terminate` 让 `wsl.conf` 生效，再核对一遍。家目录、账户和 Debian 软件包都不动，Debian 的安全更新另行考虑。验收：把发行版改成旧组件（envctl 退回版本 1、去掉 purge、改掉 profile），状态显示需要更新、终端被拒绝；更新用时 4.4 s，之后家目录里的文件和 uid 都在，purge 恢复可用；验收脚本共 25 项通过。安装版里的「需要更新」界面只做了渲染测试。
- Claude Code 专用终端（2026-12-01）：Linux 隔离环境设置好且组件最新时，新建终端里可以选 Claude Code。
  - 安装：第一次打开时经该环境自己的线路下载官方 linux-x64 版本（按发布清单核对 sha256，再确认是 x86-64 ELF，与官方安装脚本的信任方式一致；没有 Apple 签名可验），以环境自己的 uid 装进它的 Linux 家目录（envctl 3 的 `install-claude`，布局与官方安装器相同），以后复用。Windows 上不提供「复制本机程序」，服务端也拒绝。代理经常掐断 TLS 握手，所以只对一般网络失败重试，最多 3 次，每次重新开始；校验、线路、取消等错误立即停止。
  - 会话：每个登录档案在环境里有自己的配置目录（`~/.envara/claude/<档案>`，700），按环境隐私模式设置 `DISABLE_TELEMETRY`、`DO_NOT_TRACK`、`DISABLE_ERROR_REPORTING`（严格模式再加 `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`）并关闭自动更新；`claude` 走 Envara 的包装脚本（`/opt/envara/bin/claude`），固定用 claude.ai 账号登录。删除登录档案时，环境里的配置目录一并删除。
  - 登录：不做链接点击。用户从终端复制登录链接，在该环境的境舱浏览器里打开，登录后把授权码粘回终端（手动回调已在实测三确认）。
  - 安全：环境家目录归环境用户所有，root 若按路径写入可能被符号链接引到别处。所以安装、建档案目录、删档案目录都在私有挂载命名空间里，把家目录绑定到 `/home/env` 后以环境 uid 执行（`/var/lib/envara` 是 root 专用，环境 uid 本来也进不去）。实测：在档案目录里放一个指向 `/etc` 的链接，删除档案只删掉链接，`/etc` 不受影响。
  - 实测中修好的问题：下载器检查暂存目录时用 POSIX 权限位，Windows 上 Node 报的是假权限位，导致全部拒绝，现改用 `file-trust.mjs`；暂存目录改到 Envara 数据目录（`%TEMP%` 可能是 8.3 短路径，过不了 realpath 检查）。
  - 验收（`e2e-windows.mjs --claude`，yyb，rootfs `bc641213…`，envctl 3）：下载并安装 2.1.333 用时 125 s（含重试），再次安装 129 ms 复用；会话里 `claude` 是 Envara 包装脚本，档案配置目录 700，严格模式四个变量都为 1，`claude --version` 正常；交互运行 `claude` 进入首次运行界面；删除档案后目录消失；连同前面的隔离、更新和 purge 检查全部通过。
  - 浏览器 MCP（同日稍后）：环境里的 Claude 经通道使用该会话的境舱浏览器，工具和检查与 macOS 相同。
    - 发行版端：agent 新增 `connect` 模式（Claude 把它当作 stdio MCP 服务启动：先发会话令牌一行，再接通 stdin/stdout）；serve 时多一个 `browser` 服务，套接字由 `-owner browser=<uid>` 交给环境 uid（0600）。envctl 4 在 `up` 时建 `$RUN/public`，admin 层在盖住 `/run/envara` 之前把它绑定到 `/run/envara-public`，所以只有该环境看得到；`exec` 的第 6 个参数是会话令牌，包装脚本据此给 Claude 加 `--mcp-config`（令牌放在 MCP 服务自己的 `env` 里，不依赖 Claude 是否转发环境变量）。
    - Windows 端：浏览器服务（broker）新增 `direct` 传输：不建套接字、不复制脚本，直接调用同一个 `rpc()`。`electron/wsl-browser-channel.mjs` 为每条 `browser` 流读取首行令牌（限长），找到对应会话后，用和 macOS 相同的 `runBrowserMcp()` 处理后续消息；未知、已撤销或格式错误的令牌什么也得不到。会话结束、失败或线路丢失时 broker 绑定被释放，令牌同时撤销。
    - 测试：broker 的 `direct` 传输、令牌门控、Go 的 `connect` 与 `-owner` 都有单元测试；macOS 的套接字传输测试照常通过。
    - 验收中发现并修好的问题：`--mcp-config` 接受多个值，包装脚本原先把它放在用户参数前面，用户自己的参数（如 `claude mcp list`）被当成了配置文件。现在 `--settings` 紧跟其后结束列表。另外 `claude mcp list` 只列出保存过的服务，不包括 `--mcp-config` 传入的，所以不能用它检查；未登录时 `claude -p` 仍会先启动 MCP 服务再拒绝回答，验收改用它。
    - yyb 验收（rootfs `3688f2fa…`，envctl 4，用一个只回答 MCP 的替身代替真实浏览器服务）：套接字在环境里、归 uid 2001、权限 600；带会话令牌经 `connect` 的消息到达 Windows 侧并返回；错误令牌没有回应；Claude 启动时经通道完整完成 MCP 握手（`server/discover`、`initialize`、`notifications/initialized`、`tools/list`）。连同 Claude 安装、首次运行界面、隔离、更新和 purge，验收脚本 33 项全部通过。真实浏览器操作要等登录真实账号后验证。
  - 还没有：安装版里的 Claude 会话界面验收。
- 还没有：终端链接点击（不做：用户复制链接到环境浏览器即可）。

实测中发现并修正的问题：
- `wsl.exe -- 命令` 会经 shell 重新解析参数（`$`、引号、分号都会变），`wsl.exe --exec` 原样传递（含空格、中文、空参数），所以 Envara 一律用 `--exec`。
- drvfs 挂载要经 `/run/WSL` 里 WSL init 的套接字。为了让终端看不到它，环境改为两层挂载命名空间：admin 层（只有 root）保留 `/run/WSL`，Windows 文件夹挂在其共享的 `/work` 下；终端所在的 user 层由它复制而来，去掉 9p、`/run/WSL`、`/usr/lib/wsl` 和整个 `/mnt`（WSLg 和所有发行版共用的 `/mnt/wsl`），`/work` 作为 slave 跟随 admin 层。
- WSL 的 `/etc/resolv.conf` 指向 `/mnt/wsl/resolv.conf`，盖住 `/mnt` 后 DNS 就没了；user 层在盖住的 `/mnt` 里重新写入指向 fake-ip 的文件。
- drvfs 总会采用文件里已有的 Linux 属主（其他 WSL 发行版以 `metadata` 挂载时写入的），`uid=` 只对没有这类记录的文件生效，加不加 `metadata` 都一样。所以挂载不用 `metadata`：否则一个环境创建的文件，另一个环境（不同 uid）就不能写。代价是 `chmod` 不保留，文件显示为 0755（git 会自动设 `core.fileMode=false`）；其他 WSL 发行版创建过的文件在环境里只读。

验收（`native/wsl-rootfs/tests/e2e-windows.mjs`，真实模块加 node-pty/ConPTY，线路为 yyb 的 Clash，最终 rootfs sha256 `f35ef3be…`）：
- 导入约 4–6 s，第一个终端约 2 s 可用；
- shell 以环境自己的 uid（2001）运行，起始目录是所选 Windows 文件夹，可读写；时区为环境时区（`Asia/Tokyo` → JST）；
- HTTPS 经线路出去（出口为 Clash 节点 IP）；域名只解析为 fake-ip；发往 OpenDNS UDP 443 的 DNS 查询没有回应，而同一查询从 yyb 的 Fedora 发出能得到回应；
- 环境里看不到 Windows 盘、互通套接字、WSLg、`/mnt/wsl` 共享，只有一个 drvfs 挂载（所选文件夹），找不到任何 Windows 程序；只能看到自己的进程；没有 sudo，su 失败，`/etc/shadow` 不可读，其他环境的状态目录为空；
- 第二个终端加入同一环境（共享 `/tmp`，共用一个 serve 进程）；含空格和中文的文件夹可以打开；
- 关闭最后一个终端后，命名空间、`nohup`/`setsid` 起的后台进程和 Mihomo 都不剩。

### 落地需要的工作

1. 发行版：随 Envara 提供一个最小 rootfs（带校验），首次使用时 `wsl --import` 为 Envara 专用发行版；关闭 interop 和 Windows PATH；卸载时注销。rootfs 构建已完成（Debian 13 slim，见实测五）；导入、版本检查、首次导入和移除的界面、打包都已实现（见实测六）；安装包界面已在 yyb 上验收（第 6 轮）；已导入发行版的组件可以就地更新，家目录保留（见实测六）。用户需要先装好 WSL2（首次需要管理员，可能要重启）。
2. 命名空间管理：每个环境一个命名空间，启动或关闭终端时创建和清理；环境的挂载命名空间要盖住 WSL 通往 Windows 的路径（`/run/WSL`、`/mnt/wslg`、`/usr/lib/wsl` 和 9p 挂载，见实测五）。已实现：`envctl` 加 `electron/wsl-environment.mjs`，见实测六；`/etc/netns/<ns>/resolv.conf` 指向 fake-ip；所有进程不继承代理变量。
3. 路由：命名空间内的中继经 Unix 套接字和 wsl.exe stdio 通道（见实测二）接到该环境已有的认证路由（Mihomo 节点），不经过用户自己的代理客户端。通道协议 `envara-wsl-channel/1`（逐流窗口、半关闭、违规即断开）已实现：主机端 `electron/wsl-channel.mjs`（`tests/wsl-channel.test.mjs`），发行版端 `native/wsl-agent`（Go，`go test` 加上通过 `docker run -i` stdio 的互通测试，均在本机 Docker 通过；2026-11-29 在 yyb 上经真实 wsl.exe 通过，见实测四末尾）。已接入终端服务（实测六），线路凭据由 Windows 侧加上，不进入发行版。
4. 文件：用挂载命名空间只暴露该环境的家目录和用户显式选择的 Windows 文件夹（drvfs，不用 `metadata`，原因见实测六），不暴露 Windows 用户目录和 SSH 私钥；shell 不能以 root 运行。界面提示 Windows 文件夹较慢、Windows 侧改动不触发文件监听。
4a. SSH：命名空间里的 OpenSSH 沿用 macOS 的 broker 模型（ProxyCommand / askpass 经通道交给主进程），凭据留在 Windows 主进程。
5. 终端：Envara 终端通过 `wsl.exe -d <发行版> -u root --exec /opt/envara/envctl exec …` 启动命名空间内的 shell（不能用 `--`，见实测六）；Claude Code 安装在环境自己的家目录。普通终端已实现（实测六）；Claude Code 专用终端类型在 Windows 上仍未开放。
6. 链接和浏览器：Claude 登录不会主动打开浏览器（实测三），所以 Envara 终端要能点击 OSC 8 和普通 URL 并在环境浏览器里打开，用户再粘贴授权码；浏览器操作经已有的 MCP broker 和 stdio 通道交给 Envara 浏览器。浏览器侧的 WebRTC 由 Envara 浏览器内核的策略负责，需要单独核实。
7. 失败处理：Mihomo、中继或命名空间任何一个缺失时都必须断网（命名空间里没有其他出口，所以天然断网），并在终端里明确提示。已实现：环境启动失败时终端报错不启动，中途丢失时关闭该环境的终端。
