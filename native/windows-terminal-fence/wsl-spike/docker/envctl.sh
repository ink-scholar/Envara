#!/bin/sh
# Per-environment lifecycle inside the shared distro.
#   envctl.sh up NAME UID     network ns + Mihomo + relay + private mount ns holder
#   envctl.sh exec NAME CMD   one "terminal": join both namespaces as the env's uid
#   envctl.sh down NAME       kill everything of that environment, remove the ns
set -u
op=$1 N=$2
NS=env-$N; RUN=/run/envara/$N; DATA=/var/lib/envara/$N; CONF=/etc/envara/$N
# Drop to the environment's uid: su-exec on Alpine, util-linux setpriv on Debian.
# Word-split on purpose below: no element contains spaces.
if SU=$(command -v su-exec); then DROP="$SU env-$N"
else DROP="$(command -v setpriv) --reuid=env-$N --regid=env-$N --init-groups --inh-caps=-all --bounding-set=-all --no-new-privs"; fi
holder_pid() { cat $RUN/holder.pid 2>/dev/null; }

case $op in
up)
  uid=$3
  if ! id -u env-$N >/dev/null 2>&1; then
    if command -v useradd >/dev/null; then useradd -M -d /home/env -s /bin/bash -u $uid -U env-$N
    else adduser -D -H -h /home/env -s /bin/bash -u $uid env-$N; fi
  fi
  mkdir -p $RUN $CONF $DATA/home $DATA/tmp /etc/netns/$NS
  chmod 700 $RUN $DATA; chown env-$N:env-$N $DATA/home $DATA/tmp; chmod 700 $DATA/home $DATA/tmp
  ip netns add $NS && ip -n $NS link set lo up
  echo 'nameserver 198.18.0.2' > /etc/netns/$NS/resolv.conf
  # relay: the namespace's only way out is the environment's route socket
  ip netns exec $NS socat TCP-LISTEN:1080,bind=127.0.0.1,fork,reuseaddr UNIX-CONNECT:$RUN/route.sock 2>/dev/null &
  echo $! > $RUN/relay.pid
  cat > $CONF/config.yaml <<YAML
log-level: warning
ipv6: false
mode: rule
find-process-mode: off
tun: { enable: true, stack: system, device: envtun0, auto-route: true, auto-detect-interface: false, dns-hijack: ["any:53", "tcp://any:53"] }
dns: { enable: true, ipv6: false, listen: 127.0.0.1:1053, enhanced-mode: fake-ip, fake-ip-range: 198.18.0.1/16, respect-rules: true, nameserver: ["tcp://127.0.0.1:1"], proxy-server-nameserver: ["tcp://127.0.0.1:1"] }
proxies: [ { name: route, type: http, server: 127.0.0.1, port: 1080 } ]
rules: [ "NETWORK,udp,REJECT", "MATCH,route" ]
YAML
  ip netns exec $NS /opt/envara/mihomo -d $CONF > $RUN/mihomo.log 2>&1 &
  echo $! > $RUN/mihomo.pid
  # holder: the environment's private mount namespace, kept alive for every terminal
  ip netns exec $NS unshare -m --propagation private sh -c "
    mount --bind $DATA/home /home/env
    mount --bind $DATA/tmp /tmp
    mount -t tmpfs -o mode=755,size=1m tmpfs /var/lib/envara
    mount -t tmpfs -o mode=755,size=1m tmpfs /run/envara
    mount -t tmpfs -o mode=1777,size=64m tmpfs /dev/shm
    mount -t proc -o hidepid=invisible proc /proc
    # WSL's own ways to the Windows side: interop socket, WSLg (X, Wayland,
    # PulseAudio, clipboard), the Windows GPU libraries and driver store.
    if command -v findmnt >/dev/null; then for m in \$(findmnt -rn -t 9p,drvfs -o TARGET); do umount -l \$m; done; fi
    for d in /run/WSL /mnt/wslg /usr/lib/wsl; do [ -d \$d ] && mount -t tmpfs -o mode=755,size=1m tmpfs \$d; done
    exec sleep infinity" &
  echo $! > $RUN/holder.pid
  sleep 3
  ;;
exec)
  shift 2
  h=$(holder_pid)
  exec nsenter --net=/run/netns/$NS --mount=/proc/$h/ns/mnt -- \
    env -i HOME=/home/env USER=env-$N LOGNAME=env-$N SHELL=/bin/bash LANG=C.UTF-8 PATH=/usr/local/bin:/usr/bin:/bin \
    $DROP /bin/sh -c "$*"
  ;;
down)
  uid=$(id -u env-$N)
  pkill -KILL -U $uid 2>/dev/null
  for p in holder mihomo relay; do kill $(cat $RUN/$p.pid 2>/dev/null) 2>/dev/null; done
  sleep 0.5
  pkill -KILL -f "UNIX-CONNECT:$RUN/route.sock" 2>/dev/null
  ip netns del $NS 2>/dev/null
  rm -rf $RUN
  ;;
esac
