# envara-wsl-agent

The distro-side end of the Envara WSL channel (`docs/windows-terminal-fence.md` §8). The Envara main process starts it with plain pipes:

```
wsl.exe -d <Envara distro> -u root -- /opt/envara/envara-wsl-agent \
  -service route=/run/envara/<env>/route.sock [-service ...]
```

Its stdin/stdout are the channel; no TCP port is opened between Windows and the distro, and nothing depends on the WSL networking mode. Each `-service NAME=PATH` is a Unix socket (mode 0600, in a directory its owner created beforehand), owned by root unless `-owner NAME=UID` hands it to that uid.

`envara-wsl-agent connect SOCKET` is the other mode: a Claude Code session starts it as its browser MCP server. It sends the session token from `ENVARA_BROWSER_TOKEN` as the first line, then joins stdin/stdout to the socket until either side ends. Every connection to it becomes one stream to the host as that service name. The agent never names a destination: the host (`electron/wsl-channel.mjs`) decides what each name reaches, or rejects it.

The agent exits, removing its sockets, when stdin ends (exit 0), on SIGTERM/SIGINT/SIGHUP (0), or on the first frame outside the contract (2). With the agent gone, the environment's namespace has no exit left.

## Protocol `envara-wsl-channel/1`

Frame: `type u8 | stream u32 BE | length u32 BE | payload` (payload ≤ 64 KiB).

| Type | From | Meaning |
|---|---|---|
| 1 HELLO | both | `envara-wsl-channel/1`; first frame in each direction |
| 2 OPEN | agent | odd stream id; payload = service name `[a-z][a-z0-9-]{0,31}` |
| 3 ACCEPT | host | stream may carry DATA both ways |
| 4 REJECT | host | short reason; stream gone |
| 5 DATA | both | never more than the credit the peer granted |
| 6 CREDIT | both | u32 increment, sent after the bytes reached their destination |
| 7 FIN | both | sender is done writing (half-close) |
| 8 RESET | both | stream aborted |

Each stream starts with 256 KiB of credit in each direction, so a destination that stops reading holds at most one window and never stalls other streams. Frames for a stream that is already gone are dropped; any other violation (bad HELLO, DATA before ACCEPT or beyond credit, credit overflow, OPEN from the host, unknown type, oversized frame) ends the whole channel.

The rules live in two implementations that must stay in step: `electron/wsl-channel.mjs` (host, plus an agent role used by its tests) and `internal/channel` (this agent).

## Build and test

Go 1.25.0, no dependencies, static binary:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o envara-wsl-agent ./cmd/envara-wsl-agent
go vet ./... && go test ./...
node --test tests/wsl-channel.test.mjs              # host end, from the repository root
node native/wsl-agent/tests/interop.mjs <dir-with-linux-agent> <image-with-python3>   # host <-> agent over docker run -i stdio
node native/wsl-agent/tests/interop.mjs --wsl <distro> <agent-dir-in-distro>          # on Windows: over wsl.exe stdio
```

Status: tested in Docker on macOS (Linux arm64 build, `go test` and the interop script) and on Windows 11 through `wsl.exe` (linux/amd64 build, WSL kernel 6.18, all interop checks passing). Not yet bundled, and not wired into the terminal service.
