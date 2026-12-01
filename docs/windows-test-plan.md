# Windows x64 适配测试计划

本文件给在 Windows 实机上编译、测试 `windows` 分支的同学使用。测试结果是 Windows 行为的唯一证据：macOS 上的单元测试与交叉编译不能代替。每一轮测试后交回**测试报告**（见文末模板）和**日志压缩包**。

> 范围：Windows 10 22H2 / Windows 11，x64。Windows ARM64、虚拟机、Wine 不在本轮范围；如果只有虚拟机，请在报告中写明。
> 不要使用自己的日常浏览器资料、真实账号或生产代理节点做破坏性测试。请使用一次性测试账号和测试代理。

## 1. 准备环境

1. 安装 **Node.js 24 LTS x64**（或 22.12+）、**Go 1.25**、**Git for Windows**。使用 Node 自带的 npm；第 1 轮发现另装的 npm 12 默认拒绝锁文件中的部分地址，锁文件已统一为 registry.npmjs.org，如仍报 `EALLOWREMOTE` 请在报告中注明 npm 版本。
2. 开启 Windows「开发者模式」（设置 → 系统 → 开发者选项），否则普通权限不能创建符号链接，约 80 项测试会因 `EPERM` 失败。不开也可以继续，在报告中注明即可。
3. 如果需要代理才能访问 GitHub / npm：除 `HTTPS_PROXY` 外再设置 `$env:ELECTRON_GET_USE_PROXY = "true"`，否则 Electron 首次下载不走代理。不要设置 `NODE_TLS_REJECT_UNAUTHORIZED=0`。
4. 普通权限打开 PowerShell（不需要管理员）：

   ```powershell
   git clone https://github.com/ink-scholar/Envara.git
   cd Envara
   git checkout windows
   git pull
   ```

   仓库已加入 `.gitattributes`，文本文件统一以 LF 检出。第 1 轮之前克隆、且系统 `core.autocrlf=true` 的工作区，请在没有本地修改时执行一次 `git rm -r --cached -q . ; git reset --hard` 重新检出，否则内置列表哈希校验会失败。

5. 运行日志收集脚本。第一次运行会安装依赖并准备后端、终端和代理核心：

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\windows-test-collect.ps1 -Desktop
   ```

   - 脚本依次执行 `npm ci`、`native:prepare`、`backend:prepare`、`proxy:prepare`、全部单元测试、`npm run build`、`npm run test:sites`，然后执行 `npm run desktop` 打开应用。
   - 每一步都有时间限制（默认安装/构建 30 分钟、单元测试整体 60 分钟、单个测试 180 秒、桌面会话 240 分钟），超时会结束该步骤启动的整个进程树并记为 `timeout`；任何一步失败或超时，脚本最后以退出码 1 结束。可用 `-StepTimeoutMinutes`、`-TestTimeoutMinutes`、`-PerTestTimeoutSeconds` 调整。
   - 应用打开后按第 2 节逐项测试，测试结束后退出 Envara，脚本会继续收集日志。
   - 已经安装过依赖时可以加 `-SkipInstall`；只想重新做桌面测试可以加 `-SkipInstall -SkipTests -Desktop`。
   - 输出位于 `test-artifacts\windows\<时间>\` 和同名 `.zip`。脚本会把 Windows 用户名和计算机名替换为占位符，**发送前请再打开检查一遍**，不要包含代理密码、令牌或私人路径。

6. 应用内导出：「设置」中的「导出支持诊断」，把导出的文件一起放进压缩包。
7. 每个失败项请截图（使用测试数据），并记下发生时间，便于和日志对照。

如果某一步编译失败，后面的步骤可以不做，直接交回 `summary.json` 和对应步骤的 `.log`。

## 2. 测试用例

结果填写：✅ 通过 / ❌ 失败 / ⚠️ 部分可用 / ⏭️ 未测。**“预期拒绝”项看到明确的错误提示即为通过**；如果它没有报错、静默改走本机直连，请记为 ❌ 并重点说明。

### A. 编译与自动检查

| 编号 | 操作 | 预期 |
| --- | --- | --- |
| A1 | `npm ci` | 成功；`node-pty` 使用自带的 Windows 预编译文件 |
| A2 | `native:prepare` / `backend:prepare` / `proxy:prepare` | 各自成功；`build\backend\BrowseForge-sidecar.exe`、`build\backend\playwright-driver\node.exe`、`build\proxy-core\mihomo.exe` 存在 |
| A3 | `npm test` | 记录通过/失败/跳过数量；失败的测试名称写进报告 |
| A4 | `npm run build`、`npm run test:sites` | 成功 |

### B. 首次启动与界面

| 编号 | 操作 | 预期 |
| --- | --- | --- |
| B1 | 首次启动 | 先出现工作区窗口，再完成后台初始化；没有长时间白屏或崩溃 |
| B2 | 语言 | 推荐系统语言并要求确认；切换九种语言后文字不溢出、不被截断 |
| B3 | 外观 | 浅色 / 深色 / 跟随系统都正常，Windows 系统设置不被修改 |
| B4 | 布局 | 三栏布局、导航顺序、设置位于底部；窗口缩放、最大化、高 DPI（125%/150%）下显示正常 |
| B5 | 重启 | 退出后再打开，语言、外观、环境列表都保留 |

### C. 网络环境

| 编号 | 操作 | 预期 |
| --- | --- | --- |
| C1 | 添加 HTTP / HTTPS / SOCKS5 代理（带认证） | 能检测到实际出口 IP、地区，并推荐时区 |
| C2 | 添加 AnyTLS 节点 | 不需要外装 Clash；`mihomo.exe` 由 Envara 启动，检测出口成功 |
| C3 | 代理断开或密码错误 | 显示失败，不显示本机直连的 IP |
| C4 | 确认或手动选择位置 | 保存成功；Windows 系统时区不被修改 |

### D. 浏览器

每种内核（CloakBrowser、Camoufox、BrowseForge Chromium）各测一遍：

| 编号 | 操作 | 预期 |
| --- | --- | --- |
| D1 | 安装内核 | 下载与安装完成，进度和错误提示正常 |
| D2 | 启动浏览器 | 窗口打开；访问 IP 检测网站，显示的是代理出口而不是本机 IP |
| D3 | 登录测试网站后关闭再打开 | 登录状态保留，指纹信息（UA、时区、语言）和第一次一致 |
| D4 | 克隆环境 | 新环境的指纹与原环境不同 |
| D5 | 两个环境同时运行 | 互不影响，出口各自正确 |

### E. 终端

| 编号 | 操作 | 预期 |
| --- | --- | --- |
| E1 | 新建终端，选择网络和工作目录 | 使用 `cmd.exe` 启动，提示符为 `envara <目录>>`，当前目录正确 |
| E2 | 输入英文、中文、粘贴、Ctrl+C | 回显正常，无乱码，中断有效 |
| E3 | 拖动面板、展开工作区、独立窗口 | 内容随尺寸重排（`mode con` 显示的列数随之变化） |
| E4 | 复制终端 | 新建一个空闲 shell，目录和网络相同，之前的命令不会重放 |
| E5 | 关闭终端视图后重新打开 | 会话仍在，之前的输出还在 |
| E6 | 结束会话 | 进程结束；任务管理器中没有残留的 `cmd.exe` / `conhost.exe` / `OpenConsole.exe` |
| E7 | 使用代理的终端里执行 `set HTTP_PROXY` 和 `curl https://api.ipify.org` | 变量指向本机回环端口，返回代理出口 IP。**注意**：Windows 目前没有网络围栏，不读取代理变量的程序仍可能直连，终端网络说明应为“…代理，仅支持代理配置的命令行工具生效…”，不能显示“围栏阻止直接公网连接”。请记录界面上的实际描述 |
| E8 | 每个环境的终端执行 `echo %USERPROFILE%` | 指向 Envara 数据目录内该环境自己的 HOME，不是本机用户目录 |

### F. 预期拒绝（未实现部分应明确失败）

| 编号 | 操作 | 预期 |
| --- | --- | --- |
| F1 | 新建 Claude Code 专用终端 | 明确报错（需要网络围栏 / 平台不支持），不启动 CLI，也不使用本机安装的 `claude` |
| F2 | 添加 SSH 连接 | 提示“SSH 连接目前仅支持 macOS” |
| F3 | 附加应用：选择一个 `.exe` 并尝试启动 | 无法激活或启动，并说明原因；不安装驱动或服务，不弹出 UAC |
| F4 | 设置中的系统链接路由 | 显示不可用，不修改 Windows 默认浏览器 |

### G. 导出、导入与退出清理

| 编号 | 操作 | 预期 |
| --- | --- | --- |
| G1 | 从浏览器详情页导出（设置密码） | 生成加密文件 |
| G2 | 导入到新环境 | 资料恢复，原有环境不受影响；错误密码时拒绝 |
| G3 | 退出 Envara | 任务管理器中没有残留的 `BrowseForge-sidecar.exe`、`mihomo.exe`、Envara 启动的 `node.exe` 或浏览器进程 |
| G4 | 强制结束 Envara（任务管理器结束进程树）后重新打开 | 能正常启动；记录是否有残留进程或报错 |

## 3. 测试报告模板

复制以下内容填写，与日志压缩包一起交回：

```markdown
# Envara Windows 测试报告

- 测试人 / 日期：
- 分支与提交：windows @ <git rev-parse --short HEAD>
- 系统：Windows <10/11> <版本号> x64，实机/虚拟机：
- 显示缩放：  界面语言：  系统区域：
- Node / npm / Go 版本：
- 代理类型（不要写地址和密码）：

## 结果汇总
| 编号 | 结果 | 说明（现象、错误码、截图文件名、发生时间） |
| --- | --- | --- |
| A1 | | |
| ... | | |

## npm test
通过 X / 失败 Y / 跳过 Z；失败测试名称：

## 主要问题（按严重程度排序）
1. 现象 / 复现步骤 / 预期 / 实际 / 对应日志文件与时间

## 附件
- test-artifacts\windows\<时间>.zip
- 应用内导出的支持诊断文件
- 截图
```

## 4. 开发侧待办（Windows 适配）

由开发者维护，每轮根据测试报告更新。

- [x] Windows 上 POSIX 权限位和 uid 检查误判（Node 在 Windows 上把可写文件报告为 `0o666`、uid 为 0），终端配置、工作组合、缓存维护和诊断存储因此拒绝工作。已改用 `electron/file-trust.mjs`，保留文件类型、符号链接、硬链接和 realpath 检查。Windows 依赖 `%APPDATA%` 默认 ACL，尚未检查 NTFS ACL。
- [x] 第 1 轮：`check-native-pty.cjs` 成功后因 ConPTY 句柄不退出，`npm ci` / `native:prepare` 超时转源码编译。改为显式退出，并打印预编译检查失败的原因。
- [x] 第 1 轮：`proxy:prepare` 在 `create-source-archive.mjs` 因 POSIX 权限位检查失败，缺 `mihomo.exe`。Windows 上没有可保留的权限位，跳过该检查。
- [x] 第 1 轮：锁文件 283 条 `registry.npmmirror.com` 地址统一为 `registry.npmjs.org`（完整性哈希不变；使用镜像的用户由 npm 自动替换）。
- [x] 第 1 轮：新增 `.gitattributes`，统一 LF 检出，避免 CRLF 使内置列表哈希校验失败。
- [x] 第 1 轮：`terminal-browser-broker.mjs` 浏览器会话清理的 uid 比较在 Windows 恒为不一致，改用 `file-trust.mjs`。
- [x] 第 1 轮：PF 控制器和 Notion 前置服务向上遍历目录只在 `/` 停止，Windows 路径下死循环（`component-versions` 测试 100% CPU）。改为到根目录即停止。
- [x] 第 1 轮：收集脚本加入超时与进程树结束、失败时退出码 1、按路径和词边界脱敏，记录开发者模式、换行与环境变量是否存在（不记录值）。
- [x] 第 2 轮（基于 650fc1e，Windows 11 22631 实机）：B–G 桌面实测已完成。A1/A2 的 PTY 检查、`proxy:prepare`、`component-versions` 挂起和浏览器会话清理已在 8625d34 修复，下一轮需在新提交上复测。
- [x] 第 2 轮：关闭终端会话 4 次中 3 次卡在 `closing`，并拖住应用退出（E6/G3）。原因：Windows 每次进程快照都新起 `powershell.exe`（约 0.3–1 s），1.5 s 预算在发出 `pty.kill()` 之前就耗尽；之后最终核验只给 100 ms 超时，PowerShell 必然超时，结果永远是“元数据不可用”，重试也无法完成。已改为常驻一个只读元数据进程（空闲 15 s 自动退出，失败时回退单次查询）、Windows 关闭预算 6 s、最终核验至少 3 s、先走 ConPTY 正常关闭再对已核验 PID `taskkill /T /F`；多个终端的周期跟踪共享同一快照（1 s 间隔）。
- [x] 第 2 轮：`backend:prepare` 每次都从 `raw.githubusercontent.com` 下载 playwright-go LICENSE。现在依次复用 `GOMODCACHE`、仓库内 Go 模块缓存和上一次驱动产物中的同一文件，最后才下载。
- [x] 第 2 轮：Windows 引擎下载不读系统代理。侧车现在读取 `HKCU\…\Internet Settings` 中已启用的静态代理（不解析 PAC），与 macOS 读取 `scutil --proxy` 的行为一致。
- [x] 第 2 轮：终端缺少 `APPDATA`/`LOCALAPPDATA`，现指向该环境自己的配置/数据目录；Windows 上不再给 node-pty 传 `encoding`（消除每次启动的警告）；搜索框快捷键在非 macOS 显示 `Ctrl K`。
- [x] 第 3 轮（基于 e821ae0，两台 Windows 11 实机，说明见 `docs/windows-test-round3.md`）：原样安装通过（同事乙那台机器直连 GitHub 不通，需要设代理环境变量，属于网络环境）；`npm test` 约 14.5 分钟跑完，不再挂起；终端关闭 6 种方式共 30 次全部在预算内完成、无残留；常驻 `powershell.exe` 0/1/1 个，空闲约 15 s 退出；只靠系统代理下载内核成功；BrowseForge Chromium 停用提示、APPDATA 隔离、编码警告、`Ctrl K`、简短回归和导入密码错误提示都通过。
- [x] 第 3 轮：开着终端时关闭最后一个窗口，Envara 留在后台（macOS 的设计，Windows 上没有 Dock 可回到它），两台机器都观察到进程长时间不退出。现在 Windows/Linux 上关闭最后一个窗口时，如仍有运行中的终端或附加软件，弹窗确认“结束并退出”或“取消”（默认取消，九种语言），确认后走统一退出清理；没有运行中的任务就直接退出。macOS 不变。
- [x] 第 3 轮：HTTP/HTTPS 代理密码错误显示通用“无法完成 HTTPS 验证”。原因：这两种代理经内置 Mihomo 检测，Mihomo 先回应 CONNECT 再连上游，上游的 407 被吞掉。检测失败后，现在对上游代理单独发一次 CONNECT，只读状态行（隧道不发送任何数据并立即关闭）；返回 407 时改报“代理认证失败，请检查凭据”。
- [x] 第 3 轮：`npm run desktop` 按 Ctrl+C 后 Windows 上残留 Vite 的 `esbuild.exe`；开发启动器现在用 `taskkill /T /F` 结束 Vite 与 Electron 的整个进程树。
- [x] 第 3 轮：收集脚本对 JSON 转义路径（`C:\\Users\\<用户名>`）脱敏遗漏；`crlfFiles` 把 `attr/-text` 文件误报为 CRLF。均已修正。
- [x] 第 4 轮（a2ee471，开发者经 SSH 在 Windows 11 Pro 10.0.28000 实机上用 CDP + UI Automation 脚本实测，用例见 `docs/windows-test-round4.md`）：
  - 原样安装：`npm ci`（不装 Visual Studio，预编译 node-pty 可用）、`proxy:prepare`、构建、Sites 检查通过；`npm test` 3366 / 2478 通过 / 678 失败 / 7 取消（未开开发者模式），新增测试在 Windows 上全部通过。
  - `backend:prepare` 固定 `GOTOOLCHAIN=go1.25.0`：本机装的是其他 1.25.x 时，Go 会去 `proxy.golang.org` 下载 1.25.0 工具链，经代理下载中断即失败。安装 Go 1.25.0 本身即可避免（测试机器请直接装 1.25.0）。
  - Q1 关闭最后一个窗口：有终端时弹出确认（中英文均正确）；取消后窗口与 `ping -t` 继续；“结束并退出”后 14 个进程 3.7 s 内全部退出；无任务时 0.65 s 直接退出；多窗口时先关主窗口不弹窗，关最后的终端窗口弹窗，退出 3.1 s；只开 Camoufox 时不弹窗，3.2 s 内连同浏览器与 Mihomo 一起退出；重开后旧终端未复活。
  - Q2 HTTP 代理（本机 18080 认证测试代理）：错误密码 0.6 s 显示“代理认证失败，请检查凭据。”；错误端口仍为通用文案；正确密码检测成功。
  - Q3：主进程下每个终端各一对 `conhost --headless` + `cmd.exe /D /Q`，另有常驻 `powershell.exe`；没有来源不明的进程。同事甲看到的那一对应当就是未关闭的会话。
  - Q4：`npm run desktop` 收到 Ctrl+C 后 2 s 内无 `esbuild`、Electron、侧车残留。Q5：收集包中 `crlfFiles=0`，无机器名或用户目录路径。
  - Q6：Camoufox 仅经系统代理安装约 5 分钟；经认证 HTTP 出口启动 16.6 s；该环境终端 `curl` 走测试代理；复制会话与 `ping -t` 会话关闭 1.1–1.3 s，无残留。CloakBrowser、导出/导入本轮未重测。
- [x] 第 4 轮：终端底栏在网络模式为 `unknown` 时显示原始的 `UNKNOWN`（把内部状态当作协议名大写显示），现在显示“启动后读取环境网络设置。”。
- [x] 测试可移植性（第 5 轮，开发者在 Windows 11 实机上逐项排查）：`npm test` 在 Windows 上从 678 项失败降到 1 项（`browseforge-service` 旧版迁移，macOS 上同样失败，与平台无关），全量从约 14 分钟缩短到 45 秒。
  - 只测 macOS 功能的 37 个文件改用 `tests/support/platform-test.mjs` 的 `macOSOnly`；混合文件中的 macOS 功能单项用 `skip: process.platform !== 'darwin' && '原因'`；终端浏览器代理与链接通道用 `unixSocketOnly`（Windows 命名管道待做）。跳过都在测试输出中带原因。
  - 测试数据改为可移植：openssl 取 PATH 或 Git for Windows 自带（`tests/support/openssl.mjs`）；假的原生可执行文件在 Windows 上用 `whoami.exe`；附件测试在 Windows 上用 PowerShell 前台；POSIX 权限位断言只在 macOS/Linux 检查；代理内核测试改用系统分配的空闲端口（WSL 镜像网络会占用固定端口）。
  - Electron 界面测试：Windows 不绘制隐藏窗口，截图会一直等待。Windows 上改为在屏幕外显示无边框窗口（`frame: false, thickFrame: false`），“窗口不可见”的断言改为“屏幕上没有可见窗口”；像素断言容许设备像素取整与浮点误差。
  - PTY 测试：`electron.exe` 是 GUI 子系统程序，在 ConPTY 下没有 TTY，Windows 上改用控制台 `node.exe`；ConPTY 自己应答或吞掉终端查询（光标位置、OSC 11），“Envara 应答终端查询”的测试在 Windows 上跳过。
  - 产品修复：`prepare-native` 在 Windows 上无法覆盖带只读属性的旧许可文件。
- [x] Windows 界面与平台能力对齐（第 5 轮，开发者在 Windows 实机上逐项查看）：
  - 侧栏与独立终端窗口在 macOS 以外不再显示“SSH 连接”（`src/workspace-navigation.mjs`；平台未知的浏览器预览仍全部显示）。
  - 设置“打开链接”：macOS 以外显示“附加应用链接接管”为“系统链接接管目前仅支持 macOS”并禁用按钮；终端链接通道不可用时，说明改为终端链接使用系统浏览器（环境外）。
  - Claude Code：macOS 以外在创建或重开前即拒绝，错误码 `CLAUDE_CODE_UNSUPPORTED_PLATFORM`、文案“Claude Code 会话目前仅支持 macOS”；新建终端里的 Claude Code 选项禁用并说明原因。
  - 组件版本：平台不支持且未安装的组件显示“不可用”（不再是“未安装/需要检查”）；Windows 应用网络组件因启动闸门关闭标为不支持。
  - 附加软件列表：只列 GUI 子系统程序（读取 PE 头），跳过 Windows 自带组件目录，并按文件名排除卸载、安装、更新、崩溃报告和辅助程序。实测从 462 项（大多是 Git 的命令行工具）降到 65 项，Chrome、Edge、Everything 等都在列表中。
  - 内核安装：界面显示下载百分比；失败信息不再重复几十行进度。
  - 启动诊断：排队中的写入合并为最新一份，连续多个阶段只写两次（Windows 上每次写入较慢，之前会超出 250 ms 的确认等待）。
- [ ] Windows 附加软件列表仍会因目录数量上限而扫描不完整，也还有厂商辅助程序。更可靠的来源是开始菜单快捷方式（需要解析 `.lnk`），待做。
- [ ] 缓存清理在 Windows 上按设计保持只读（代码要求有 NTFS ACL 检查才开放），测试已按此断言。是否实现 ACL 检查，待决定。
- [ ] `browseforge-service` 的旧版迁移测试（`ERR_FS_CP_EEXIST`）在 macOS 与 Windows 上都失败，与 Windows 无关，单独排查。
- [x] node-pty 关闭会话时会 fork 一个列出控制台进程的 agent（在应用里是 Electron 进程），继承应用的 stdout/stderr；shell 已退出时 AttachConsole 失败，完整堆栈会打进日志，node-pty 还要等 5 s 才回退。现在只对 Envara 自己创建的 PTY，改为静默运行同一个 agent，它一退出就回退到 shell PID（`quietConsoleListAgent`），保留原有的兜底清理。
- [x] `Unable to refresh workspace: Unable to reach the local BrowseForge service`：来源是安装内核后侧车 stop/start 的空档期正好碰上 4 s 一次的定时刷新。现在这段时间标记 `restarting`、跳过刷新，重启完成后侧车会自己触发刷新。
- [x] `npm test` 在 `%TEMP%` 留下的 `envara*` 目录来自中途崩溃、没跑到清理的测试，第 5 轮修好这些测试后已不再新增。`playwright-driver` / `proxy-core` 输出目录的重命名，在 Windows 上遇到 EPERM/EBUSY/EACCES 时会短暂重试（`scripts/rename-with-retry.mjs`），其他错误和其他平台立即报错。
- [x] npm 12：`package.json` 的 `allowScripts` 允许 `node-pty@1.1.0`、`esbuild@0.25.12`，拒绝 `electron-winstaller@5.4.0`（它的脚本只为 Squirrel 准备 7-Zip，Envara 打的是 NSIS 包）。在 Windows 上用 npm 12.2.3 实测：`npm ci` 没有警告，`install-scripts ls` 显示没有未审查的包，PTY 检查、构建和 `dist:win` 都通过；npm 11 和 npm 12 打出的包逐目录字节数相同。升级这三个依赖时，记得同步更新这里的版本号。
- [x] BrowseForge Chromium Windows 运行时（上游 `nczz/browseforge-runtime-chromium` v0.1.6-alpha.0）缺少 `150.0.7871.101.manifest`，`chrome.exe` 因 SxS 配置错误无法启动；补齐后页面时区与 Intl locale 仍取宿主值。已在 Windows 上停用该内核（`electron/engine-platform-hold.mjs`）：内核列表显示不可用及原因，安装、新建和启动都给出明确提示，且不会成为默认内核。
- [ ] BrowseForge Chromium 在 Windows 上保持停用（2026-11-27 决定），不在 Envara 侧补 manifest 或时区。只有上游发布修好 Windows 运行时后才重新评估（截至 2026-11-27 仍是 v0.1.6-alpha.0）。
- [ ] 引擎下载进度：侧车给出字符串进度，界面只显示“安装中…”；失败文案重复大量进度行。
- [ ] 待在 macOS 上复现后判断：Camoufox canvas 哈希重开后变化（D3）。（导入密码错误的提示已在第 3 轮确认正常；HTTP 407 已修正。）
- [ ] 界面：Windows 上仍显示 macOS 专属的“SSH 连接”导航；系统链接路由控件被隐藏而非显示不可用；设置中“终端链接使用所选浏览器”在链接通道不可用时不成立；Windows 附加软件目录未过滤安装器与系统辅助程序；Claude 拒绝文案应说明“Windows 暂不支持”而非“安装无效”。
- [ ] 单元测试在 Windows 上的可移植性：约 570 项失败来自测试本身的 POSIX 假设（`/usr/bin/true`、`/tmp`、Unix socket、`process.getuid`、`openssl`、gzip 夹具等）和 macOS 专属测试文件。需要为 macOS 专属测试加平台跳过，并把通用测试改为可移植夹具，以便区分真实的 Windows 缺陷。
- [ ] `realpath` 与原路径逐字比较：如果出现大小写、8.3 短路径或 `\\?\` 前缀差异导致 `UNSAFE_PATH`，需要改为 Windows 规范化比较。
- [x] 终端链接通道（第 5 轮）：Windows 上改用命名管道 `\\.\pipe\envara-link-<每次启动随机>`，环境令牌照旧逐请求校验；目录检查改用 `file-trust.mjs`，不再报“终端链接通道目录不安全”。终端里的 `BROWSER` 是一条 PowerShell 命令行，运行 `electron/terminal-link-shim.ps1`，**不用 .cmd 批处理**，否则 URL 里的 `&`、`|` 会被 cmd 当成命令执行。脚本只接受 http/https 链接，通过管道交给 Envara，按环境浏览器打开。实测带 `&`、`|` 的链接原样送达、没有执行任何命令；令牌错误、通道缺失、非网页参数都会拒绝，也不会改用宿主浏览器。macOS 专用的系统链接接管通道在其他平台不再创建（启动时不再报错）。
  - 限制：只有遵循 `BROWSER` 的工具会走环境浏览器（Python `webbrowser`、`gh`、`gcloud` 等）。cmd 的 `start <url>`、`explorer <url>` 等直接调用 Windows 默认浏览器，不经过 Envara；Windows 没有 macOS `open` 那样能在 PATH 里替换的入口。
- [ ] 终端默认 shell 为 `cmd.exe`，终端附件仅支持 PowerShell；评估是否改为默认 PowerShell 或让用户选择。
- [ ] Windows 终端网络围栏：没有经过验证的边界之前，界面继续显示“仅支持代理配置的命令行工具生效”；Claude 专用会话继续拒绝。
- [ ] Claude Code：官方 Windows 原生安装的下载校验（`claude-code-download.mjs` 目前仅支持 darwin）与 PE 识别（`claude-code-installation.mjs`）；依赖终端围栏，暂不启用。
- [ ] SSH、系统链接路由：目前仅限 macOS，Windows 上保持明确提示。
- [ ] 附加应用：WinDivert 路由的 DNS 归属与守护进程故障阻断两项缺口完成前保持关闭（见 `native/windows-app-routing/README.md`）。
- [x] 打包验收（第 5 轮，Windows 11 Pro 10.0.28000 实机，提交 63d4164 + 工作区）：`npm run dist:win` 在 Windows 上 132 s 生成未签名 NSIS 安装包 `Envara-1.3.2-win-x64.exe`（186 MB，按用户安装，可改目录）。构建需要 Go 1.25.0 和一个 x64 C 编译器：没有 MSVC 时用便携 llvm-mingw，设 `ENVARA_WINDOWS_CC=<llvm-mingw>\bin\x86_64-w64-mingw32-gcc.exe`；下载 NSIS 和 WinDivert 需要网络。
  - 静默安装到默认目录（`%LOCALAPPDATA%\Programs\Envara`，612 MB）用时 16 s：开始菜单、桌面快捷方式和卸载登记都已建立，`%APPDATA%\Envara` 不受影响。
  - 安装版首次启动：从 `app.asar` 运行，识别已有的环境与 Camoufox；侧车、Playwright 驱动和 Mihomo 都从安装目录运行；终端（打包后的 node-pty / ConPTY）和命名管道链接通道正常；Camoufox 经认证代理启动用时 18 s；组件版本中平台不支持的项显示“不可用”；应用更新显示“此平台暂不支持应用内更新”。
  - 开着终端和浏览器时关闭窗口会弹出确认；选“结束并退出”后，22 个进程（含 9 个 camoufox）在 3.1 s 内全部退出。
  - 静默卸载约 10 s：安装目录、两个快捷方式和卸载登记都已删除；用户数据前后都是 855 个文件、1005 MB，未变。
  - 安装到含空格和中文的自定义目录（`…\自定义 安装\Envara`）：安装、启动（侧车从该目录运行）、退出、卸载都正常。
  - 未覆盖：代码签名（未配置证书，安装时会出现 SmartScreen 提示）；从未运行过 Envara 的全新用户首次启动（开发版已验证过空数据下的语言选择首屏）；覆盖升级安装。
- [x] Linux 隔离终端（第 6 轮，2026-11-30，开发者在 yyb 实机上，提交 0bd7c3d，设计与细节见 `docs/windows-terminal-fence.md` §8 实测五、六）：
  - 构建：rootfs 在 macOS 的 Docker 里用 `npm run wsl:rootfs` 构建（87 MiB，可复现），拷到 Windows 构建机的 `build\wsl-rootfs`。`npm run dist:win` 先运行 `npm run wsl:verify` 再打包，用时 164 s，安装包 276 MB（比第 5 轮多出的 90 MB 是 rootfs）。
  - 静默安装到含空格和中文的目录，`resources\wsl-rootfs` 里有 rootfs 和清单。
  - 以下界面操作都经 CDP 在安装版里完成，环境 Q6-cf 的线路是需要认证的测试代理（`127.0.0.1:18080`，经 Clash 出去）：
    - 新建终端时，未导入的状态显示「此终端将直接在 Windows 上运行」和「设置 Linux 隔离环境…」；状态检查不启动 WSL；
    - 确认后导入用时 4.2 s，状态变为「在隔离的 Linux 环境中运行」；
    - 打开终端用时 6.5 s：账户 `env-…`（uid 2001），起始目录是所选文件夹（`/work/…`），时区 Asia/Tokyo，出口 IP 为线路出口，域名解析为 fake-ip，`/mnt` 和 `/run/WSL` 没有 Windows 的东西；测试代理收到的 CONNECT 都带着正确的认证；
    - 底部网络说明显示 Linux 隔离环境的文字；
    - 终端运行时「移除」被拒绝并给出提示；关闭终端后移除成功，WSL 里不再有 Envara 发行版；
    - 退出应用后没有残留进程。
  - 随后的改动：确认面板里的「取消」改为「返回」，避免和整个窗口的「取消」并排时意思不清。
  - 未覆盖：已导入的发行版如何随应用升级（envctl 或 agent 变化时目前只会报版本不一致）；从界面删除环境时的 purge（验收脚本已在 WSL 中验证）；没有 WSL 2 的电脑上的提示（只在单元测试里渲染过）。
