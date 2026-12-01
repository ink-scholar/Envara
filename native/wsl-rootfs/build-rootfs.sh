#!/bin/sh
# Builds the Envara WSL rootfs (Debian slim) as a reproducible tar.gz.
# Runs as root in a privileged Linux builder with debootstrap, GNU wget, GNU tar
# and gzip; scripts/prepare-wsl-rootfs.mjs starts it in Docker and supplies:
#   ROOTFS_ARCH ROOTFS_SUITE ROOTFS_MIRROR ROOTFS_INRELEASE_SHA256 ROOTFS_RELEASE_SHA256 ROOTFS_PACKAGES
#   SOURCE_DATE_EPOCH ROOTFS_CACHE ROOTFS_OVERLAY ROOTFS_OUT ROOTFS_PACKAGE_LIST
#
# Trust: the mirror is a fixed snapshot, so its Release file never changes and
# InRelease (and the Release inside it) are pinned by SHA-256. debootstrap checks
# each Packages index against Release and every .deb against Packages, and the
# files it actually used are checked against the pins before anything is
# packed. No GPG key is needed in the builder.
set -eu
: "${ROOTFS_ARCH:?}" "${ROOTFS_SUITE:?}" "${ROOTFS_MIRROR:?}" "${ROOTFS_INRELEASE_SHA256:?}" "${ROOTFS_RELEASE_SHA256:?}" "${ROOTFS_PACKAGES:?}"
: "${SOURCE_DATE_EPOCH:?}" "${ROOTFS_CACHE:?}" "${ROOTFS_OVERLAY:?}" "${ROOTFS_OUT:?}" "${ROOTFS_PACKAGE_LIST:?}"
T=/work/rootfs
log() { printf '[rootfs] %s\n' "$*" >&2; }
fail() { log "FAILED: $*"; exit 1; }
sha_is() { [ "$(sha256sum "$2" | cut -d" " -f1)" = "$1" ]; }

# Snapshot downloads can stall; never wait forever on one file.
cat > /etc/wgetrc <<'RC'
timeout = 30
tries = 20
waitretry = 5
retry_connrefused = on
RC

case "$(uname -m)/$ROOTFS_ARCH" in
  x86_64/amd64|aarch64/arm64) ;;
  *) [ -e /proc/sys/fs/binfmt_misc/register ] || mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc
     ls /proc/sys/fs/binfmt_misc | grep -q . || fail "no binfmt emulation for $ROOTFS_ARCH" ;;
esac

mkdir -p /work "$ROOTFS_CACHE"
log "checking the pinned Release of $ROOTFS_MIRROR $ROOTFS_SUITE"
for attempt in 1 2 3 4 5; do wget -q -O /work/InRelease "$ROOTFS_MIRROR/dists/$ROOTFS_SUITE/InRelease" && break
  [ "$attempt" = 5 ] && fail "cannot fetch InRelease"; sleep 5; done
sha_is "$ROOTFS_INRELEASE_SHA256" /work/InRelease || fail "InRelease does not match the pinned SHA-256"

log "debootstrap $ROOTFS_SUITE/$ROOTFS_ARCH minbase + $ROOTFS_PACKAGES"
# wget does not retry TLS failures, and the snapshot server drops some; start
# over (cheap: verified .debs stay cached) a few times before giving up.
for attempt in 1 2 3; do
  rm -rf "$T"
  debootstrap --variant=minbase --arch="$ROOTFS_ARCH" --include="$ROOTFS_PACKAGES" \
    --no-check-gpg --cache-dir="$ROOTFS_CACHE" "$ROOTFS_SUITE" "$T" "$ROOTFS_MIRROR" >&2 && break
  tail -20 "$T/debootstrap/debootstrap.log" >&2 2>/dev/null || true
  [ "$attempt" = 3 ] && fail debootstrap
  log "debootstrap attempt $attempt failed; retrying"; sleep 10
done

# The Release debootstrap verified Packages against must be the pinned one.
# debootstrap takes it from InRelease when it can (keeping InRelease byte for
# byte, and dropping Release's final newline) and from Release otherwise.
lists="$T/var/lib/apt/lists"; base=$(echo "${ROOTFS_MIRROR#*://}" | sed 's#/*$##; s#/#_#g')_dists_${ROOTFS_SUITE}
[ -f "$lists/${base}_Release" ] || { ls -la "$lists" >&2; fail "debootstrap left no Release to check"; }
{ cat "$lists/${base}_Release"; if [ -n "$(tail -c1 "$lists/${base}_Release")" ]; then echo; fi; } > /work/Release.used
sha_is "$ROOTFS_RELEASE_SHA256" /work/Release.used || fail "debootstrap used a Release that does not match the pin"
if [ -f "$lists/${base}_InRelease" ]; then
  sha_is "$ROOTFS_INRELEASE_SHA256" "$lists/${base}_InRelease" || fail "debootstrap used an InRelease that does not match the pin"
fi

log "slimming (docs, man pages, locales; copyright files stay)"
mkdir -p "$T/etc/dpkg/dpkg.cfg.d"
cat > "$T/etc/dpkg/dpkg.cfg.d/envara-slim" <<'CFG'
path-exclude /usr/share/doc/*
path-include /usr/share/doc/*/copyright
path-exclude /usr/share/man/*
path-exclude /usr/share/info/*
path-exclude /usr/share/groff/*
path-exclude /usr/share/lintian/*
path-exclude /usr/share/linda/*
path-exclude /usr/share/locale/*
path-include /usr/share/locale/locale.alias
CFG
find "$T/usr/share/doc" -mindepth 1 -not -name copyright -not -type d -delete
find "$T/usr/share/doc" -mindepth 1 -type d -empty -delete
rm -rf "$T"/usr/share/man/* "$T"/usr/share/info/* "$T"/usr/share/groff/* "$T"/usr/share/lintian/* "$T"/usr/share/linda/*
find "$T/usr/share/locale" -mindepth 1 -maxdepth 1 -not -name locale.alias -exec rm -rf {} +

log "apt sources and Envara files"
rm -f "$T/etc/apt/sources.list"
cat > "$T/etc/apt/sources.list.d/debian.sources" <<SRC
Types: deb
URIs: http://deb.debian.org/debian
Suites: $ROOTFS_SUITE $ROOTFS_SUITE-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: http://deb.debian.org/debian-security
Suites: $ROOTFS_SUITE-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
SRC
cp -a "$ROOTFS_OVERLAY/." "$T/"
(cd "$ROOTFS_OVERLAY" && find . -mindepth 1) | while read -r f; do chown -h 0:0 "$T/$f"; done
# Mount points and state roots; per-environment contents are created at run time.
install -d -m 755 "$T/home/env" "$T/etc/envara" "$T/work"
install -d -m 700 "$T/var/lib/envara"

chroot "$T" /usr/bin/dpkg-query -W -f '${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n' \
  | LC_ALL=C sort > "$ROOTFS_PACKAGE_LIST"

log "cleaning machine-specific and cached state"
rm -rf "$T"/var/lib/apt/lists/* "$T"/var/cache/apt/* "$T"/var/cache/debconf/*-old "$T"/var/lib/dpkg/*-old \
  "$T"/debootstrap "$T"/tmp/* "$T"/var/tmp/* "$T"/root/.bash_history "$T"/var/cache/ldconfig/aux-cache
find "$T/var/log" -type f -exec truncate -s 0 {} +
rm -f "$T/etc/hostname" "$T/etc/resolv.conf"   # WSL writes both
: > "$T/etc/machine-id"

log "packing"
mkdir -p "$(dirname "$ROOTFS_OUT")"
(cd "$T" && tar --sort=name --numeric-owner \
    --mtime="@$SOURCE_DATE_EPOCH" --clamp-mtime \
    --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
    --exclude='./dev/*' --exclude='./proc/*' --exclude='./sys/*' --exclude='./run/*' \
    -cf - .) | gzip -n -9 > "$ROOTFS_OUT.partial"
mv "$ROOTFS_OUT.partial" "$ROOTFS_OUT"
log "done: $(du -h "$ROOTFS_OUT" | cut -f1)"
