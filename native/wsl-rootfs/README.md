# Envara WSL rootfs

The Linux side of the Windows terminal isolation (`docs/windows-terminal-fence.md` §8): one WSL2 distro that Envara imports with `wsl --import`, in which every environment gets its own network namespace, mount namespace and uid.

```bash
npm run wsl:rootfs                                   # needs Docker, Go 1.25.0, network
node scripts/prepare-wsl-rootfs.mjs --agent <linux-amd64 envara-wsl-agent>   # without Go
```

Output in `build/wsl-rootfs/`: `envara-wsl-rootfs-amd64.tar.gz` and `envara-wsl-rootfs-amd64.json` (manifest: every Debian package with its source package and version, the snapshot and Release digest, and the digests of the Envara files).

## Contents

- Debian 13 (trixie) `minbase`, slimmed like the official slim images (no docs, man pages or locales; `copyright` files stay), plus `ca-certificates curl git iproute2 less procps socat`. `nsenter`, `unshare` and `setpriv` come with util-linux in minbase.
- `/opt/envara/envara-wsl-agent`: the channel agent (`native/wsl-agent`), static linux/amd64.
- `/opt/envara/mihomo`: the pinned Mihomo core (`scripts/prepare-proxy-core.mjs`, linux-amd64-compatible v1.19.32), license and source notice in `/opt/envara/licenses/mihomo/`. The corresponding source archive ships with the app's proxy core resources.
- `/etc/wsl.conf`: no drive automount, no Windows interop or PATH, no systemd, default user root. Envara mounts one chosen Windows folder per environment itself, inside that environment's mount namespace.
- `/home/env` (mount point for each environment's home) and `/var/lib/envara` (mode 700, per-environment state).
- No `/etc/resolv.conf` or `/etc/hostname` (WSL writes them), empty `/etc/machine-id`, no apt lists or caches. apt sources point at deb.debian.org for later updates.

## How it is built

`build-rootfs.sh` runs as root in a privileged Alpine container (`ENVARA_WSL_ROOTFS_BUILDER`, default `alpine:3.21`) with debootstrap. amd64 builds on an arm64 host run debootstrap's second stage under the host's binfmt emulation.

Trust: packages come from a fixed `snapshot.debian.org` timestamp, whose `InRelease` (and the `Release` it signs) never change and are pinned by SHA-256 in `WSL_ROOTFS`. debootstrap checks each Packages index against Release and every .deb against Packages, and the Release it actually used (taken from InRelease or fetched directly, depending on what the server answered) is compared to the pin before packing, plus InRelease when debootstrap kept it. debootstrap drops the final newline of a Release it extracts; that is the only difference tolerated. No GPG keyring is needed in the builder: the keyring in Alpine 3.21 predates the trixie archive keys. To move to a newer snapshot: verify that snapshot's `InRelease` signature once with current Debian archive keys, then update `snapshot`, `debianVersion`, `inReleaseSha256` and `releaseSha256` together.

Reproducibility: file times are clamped to the snapshot time, entries are sorted, owners are numeric and gzip carries no timestamp. Downloaded .debs are cached in `.cache/wsl-rootfs/debs` (snapshot.debian.org is slow; the cache is checked like a fresh download).

Licensing: the rootfs redistributes Debian packages. The manifest lists each binary package with its source package and version; all sources are available from the same snapshot. Release packaging must decide how to offer them (written offer or bundled source) before the rootfs ships.
