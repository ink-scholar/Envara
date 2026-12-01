# Envara WSL rootfs

The Linux side of the Windows terminal isolation (`docs/windows-terminal-fence.md` §8): one WSL2 distro that Envara imports with `wsl --import`, in which every environment gets its own network namespace, mount namespace and uid.

```bash
npm run wsl:rootfs                                   # needs Docker, Go 1.25.0, network
node scripts/prepare-wsl-rootfs.mjs --agent <linux-amd64 envara-wsl-agent>   # without Go
```

`npm run dist:win` packs `build/wsl-rootfs` into the Windows installer after `npm run wsl:verify` has checked it against its manifest and this checkout's `envctl` and `wsl.conf`; build it on a machine with Docker and copy it to the Windows build machine.

Output in `build/wsl-rootfs/`: `envara-wsl-rootfs-amd64.tar.gz` and `envara-wsl-rootfs-amd64.json` (manifest: every Debian package with its source package and version, the snapshot and Release digest, and the digests of the Envara files).

## Contents

- Debian 13 (trixie) `minbase`, slimmed like the official slim images (no docs, man pages or locales; `copyright` files stay), plus `ca-certificates curl git iproute2 less procps socat tzdata`. `nsenter`, `unshare` and `setpriv` come with util-linux in minbase.
- `/opt/envara/envara-wsl-agent`: the channel agent (`native/wsl-agent`), static linux/amd64.
- `/opt/envara/envctl`: environment control, run by Envara as root through `wsl.exe -d <distro> -u root --exec` (see below).
- `/etc/profile.d/envara.sh`: puts `~/.local/bin` (where Claude Code installs) back on PATH, which Debian's `/etc/profile` resets.
- `/opt/envara/mihomo`: the pinned Mihomo core (`scripts/prepare-proxy-core.mjs`, linux-amd64-compatible v1.19.32), license and source notice in `/opt/envara/licenses/mihomo/`. The corresponding source archive ships with the app's proxy core resources.
- `/etc/wsl.conf`: no drive automount, no Windows interop or PATH, no systemd, default user root. Envara mounts one chosen Windows folder per environment itself, inside that environment's mount namespace.
- `/home/env` (mount point for each environment's home), `/work` (mount point for chosen Windows folders) and `/var/lib/envara` (mode 700, per-environment state).
- No `/etc/resolv.conf` or `/etc/hostname` (WSL writes them), empty `/etc/machine-id`, no apt lists or caches. apt sources point at deb.debian.org for later updates.

## How it is built

`build-rootfs.sh` runs as root in a privileged Alpine container (`ENVARA_WSL_ROOTFS_BUILDER`, default `alpine:3.21`) with debootstrap. amd64 builds on an arm64 host run debootstrap's second stage under the host's binfmt emulation.

Trust: packages come from a fixed `snapshot.debian.org` timestamp, whose `InRelease` (and the `Release` it signs) never change and are pinned by SHA-256 in `WSL_ROOTFS`. debootstrap checks each Packages index against Release and every .deb against Packages, and the Release it actually used (taken from InRelease or fetched directly, depending on what the server answered) is compared to the pin before packing, plus InRelease when debootstrap kept it. debootstrap drops the final newline of a Release it extracts; that is the only difference tolerated. No GPG keyring is needed in the builder: the keyring in Alpine 3.21 predates the trixie archive keys. To move to a newer snapshot: verify that snapshot's `InRelease` signature once with current Debian archive keys, then update `snapshot`, `debianVersion`, `inReleaseSha256` and `releaseSha256` together.

Reproducibility: file times are clamped to the snapshot time, entries are sorted, owners are numeric and gzip carries no timestamp. Downloaded .debs are cached in `.cache/wsl-rootfs/debs` (snapshot.debian.org is slow; the cache is checked like a fresh download).

Licensing: the rootfs redistributes Debian packages. The manifest lists each binary package with its source package and version; all sources are available from the same snapshot. Release packaging must decide how to offer them (written offer or bundled source) before the rootfs ships.

## envctl

Envara always calls it through `wsl.exe --exec`, which passes every argument unchanged; `wsl.exe --` would re-parse them through a shell (spaces, `$`, quotes, CJK and empty arguments were checked on Windows 11).

- `envctl serve NAME`: brings up environment NAME, then runs the agent on stdin/stdout. One environment is:
  - a uid of its own from 2001 up (WSLg owns uid 1000's runtime directory), kept with its home in `/var/lib/envara/NAME/`;
  - a network namespace whose only exit is Mihomo's TUN, sending TCP as HTTP CONNECT to a relay on `127.0.0.1:1080`, then over the route socket and the channel to Envara on Windows, where `electron/wsl-route.mjs` adds the route's credentials (they never enter the distro). UDP is rejected and DNS answers are fake-ip;
  - two mount namespaces kept by holder processes. The **admin** one (root only) still reaches WSL's init through `/run/WSL`, which the drvfs mount helper needs, so Windows folders are mounted there under a shared `/work`. The **user** one, which terminals join, is a copy without 9p mounts, `/run/WSL`, `/usr/lib/wsl` or anything under `/mnt` (WSLg and the `/mnt/wsl` share used by every distro); its `/work` is a slave of the admin one. Both have private `/home/env`, `/tmp`, `/dev/shm`, `/proc` with `hidepid`, and cover the other environments' state, the route sockets, configs and namespace names.
  When the agent ends (Envara closes the pipe, crashes or kills wsl.exe) everything of NAME is killed by uid and removed.
- `envctl install-claude NAME VERSION`, `envctl claude-status NAME`, `envctl claude-account-remove NAME ACCOUNT`: the environment's own Claude Code installation (binary on stdin, already verified by Envara) and login-profile directories. Everything inside a home runs as that environment's uid, with the home bound at `/home/env` in a private mount namespace, so a symlink planted in the home cannot redirect root.
- `envctl purge NAME`: deletes NAME's home (with its sign-ins), account and config; refused while NAME runs. Envara calls it when the environment is deleted.
- `envctl exec NAME TZ [WINDOWS_DIR [ACCOUNT PRIVACY]]`: one terminal; with ACCOUNT and PRIVACY a Claude Code session (that profile's config directory, the privacy variables, `/opt/envara/bin/claude` first on PATH). Mounts the folder (drvfs `uid=…,gid=…,umask=022`, without `metadata`) once per environment and starts `bash --login` there as the environment's uid, with `env -i`, `setpriv --no-new-privs` and no capabilities.

drvfs limits: without `metadata`, `chmod` does not persist and files show as 0755; git notices and sets `core.fileMode=false` for repositories it creates. Linux owners that another WSL distro already stored in a folder (its own `metadata` mount) are honoured by drvfs in any case, so such files are read-only inside Envara environments. With `metadata` it would be worse: files one environment creates would be read-only for every other environment.

## Updating an installed distro

Installing a newer Envara replaces the app, not the imported distro. `WslDistro.outdatedFiles()` compares the digests of Envara's five files in the distro (`/opt/envara/envctl`, `/opt/envara/envara-wsl-agent`, `/opt/envara/mihomo`, `/etc/wsl.conf`, `/etc/profile.d/envara.sh`) with the manifest; any difference refuses terminals until the user confirms an update. `WslDistro.update()` does not rely on the distro's envctl: it passes `UPDATE_SCRIPT` through `--exec /bin/sh -c`, streams the bundled rootfs on stdin, extracts only those files (and the Mihomo licenses) into a staging directory, checks every one against the manifest, renames them into place, then terminates the distro so `wsl.conf` applies. Homes, accounts and Debian packages are untouched.

## Windows acceptance

`tests/e2e-windows.mjs` runs the real Windows-side modules (`WslDistro`, `WslEnvironmentManager`, `TerminalWslFence`) with node-pty/ConPTY against a separately named distro, and unregisters it afterwards (`--keep` leaves it):

```powershell
node native\wsl-rootfs\tests\e2e-windows.mjs <repo> <rootfs.tar.gz> <manifest.json> <local-http-proxy-port> <folder> [<checkout-with-node-pty>] [--keep]
```

The folder should be created by Windows (not through another WSL distro; see the drvfs limits above).
