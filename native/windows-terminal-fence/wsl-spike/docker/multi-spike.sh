#!/bin/sh
# Two environments side by side in one distro (items 3 and 4 of the WSL plan).
cd /spike
E="sh /spike/envctl.sh"
say() { printf '\n== %s\n' "$1"; }
mkdir -p /home/env
uname -r

# ---- the outside world and two distinct routes (stand-ins for the Windows side)
ip netns add world
ip link add veth-r type veth peer name veth-w
ip link set veth-w netns world
ip addr add 10.9.0.1/24 dev veth-r; ip addr add 10.9.0.2/24 dev veth-r; ip link set veth-r up
ip -n world addr add 10.9.0.100/24 dev veth-w; ip -n world link set veth-w up; ip -n world link set lo up
ip netns exec world python3 world.py world 10.9.0.100 /tmp/world.log &
ip netns exec world tcpdump -i veth-w -n -l 'not (tcp port 80)' > /tmp/world-other.txt 2>/dev/null &
DUMP=$!

$E up a 2001; $E up b 2002
python3 world.py route /run/envara/a/route.sock 10.9.0.1 &
python3 world.py route /run/envara/b/route.sock 10.9.0.2 &
sleep 1

say "3a. each environment leaves through its own route"
printf 'a: '; $E exec a 'curl -s -m 10 http://site.test/a'
printf 'b: '; $E exec b 'curl -s -m 10 http://site.test/b'

say "3b. 2 x 40 concurrent requests, counted at the world by source address"
: > /tmp/world.log
for i in $(seq 40); do $E exec a "curl -s -m 15 -o /dev/null http://site.test/A$i" & $E exec b "curl -s -m 15 -o /dev/null http://other.test/B$i" & done; wait_pids=$(jobs -p); sleep 12
printf 'from a-route (10.9.0.1): A=%s B=%s\n' "$(grep -c 'client=10.9.0.1 path=/A' /tmp/world.log)" "$(grep -c 'client=10.9.0.1 path=/B' /tmp/world.log)"
printf 'from b-route (10.9.0.2): A=%s B=%s\n' "$(grep -c 'client=10.9.0.2 path=/A' /tmp/world.log)" "$(grep -c 'client=10.9.0.2 path=/B' /tmp/world.log)"

say "3c. UDP, raw DNS and direct IP from inside (expected: none reach the world)"
$E exec a 'python3 -c "
import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b\"x\",(\"10.9.0.100\",9999)); print(\"udp sent (should be rejected by mihomo)\")"' 2>&1
$E exec a 'dig +short +time=2 +tries=1 leak-a.test @10.9.0.100; echo "dig exit $?"'
$E exec b 'curl -s -m 5 -o /dev/null -w "direct-ip http=%{http_code}\n" http://10.9.0.100/direct'
grep -c 'path=/direct' /tmp/world.log | sed 's/^/direct-ip request arrived via a route: /'

say "3d. a second terminal joins the same environment"
$E exec a 'echo $$ > /tmp/t1.pid; sleep 300' &
sleep 1
$E exec a 'echo "sees terminal 1 pid in its own /tmp: $(cat /tmp/t1.pid)"; ls /proc | grep -c "^[0-9]" | sed "s/^/visible processes: /"; /sbin/ip -br link | cut -c1-30; curl -s -m 5 http://site.test/second'

say "4a. file isolation between environments"
$E exec a 'echo secret-a > ~/secret.txt; echo shm-a > /dev/shm/a; echo tmp-a > /tmp/a; id'
$E exec b 'id; echo "HOME=$HOME"; ls -la ~; echo "--- /tmp:"; ls /tmp; echo "--- /dev/shm:"; ls /dev/shm; echo "--- other homes:"; ls /var/lib/envara 2>&1; find / -name secret.txt 2>/dev/null | head; echo "--- route sockets visible:"; ls /run/envara 2>&1'
say "4a2. WSL paths to Windows inside the environment (expected: empty or absent)"
$E exec b 'for d in /run/WSL /mnt/wslg /usr/lib/wsl /tmp/.X11-unix; do printf "%s: %s\n" $d "$(ls -A $d 2>&1 | tr "\n" " ")"; done; grep -cE " (9p|drvfs) " /proc/self/mounts | sed "s/^/9p or drvfs mounts: /"'
say "4b. process isolation"
$E exec b 'echo "b sees pids:"; ps -eo pid,user,args | head -20; kill -0 $(pgrep -f "sleep 300" | head -1) 2>&1 || echo "no a process visible to signal"'
say "4c. b reaches a's route socket by path? (namespace hides it)"
$E exec b 'socat -u OPEN:/dev/null UNIX-CONNECT:/proc/1/root/run/envara/a/route.sock 2>&1 | head -1; ls /proc/1/root/ 2>&1 | head -1'

say "4d. escapes for env-b"
$E exec a 'python3 -c "
import socket,time; s=socket.socket(socket.AF_UNIX); s.bind(\"\\0envara-abstract-a\"); s.listen(1); time.sleep(8)"' &
sleep 1
$E exec a 'echo "a sees its own data: $(cat ~/secret.txt) $(cat /tmp/a) $(cat /dev/shm/a)"'
$E exec b 'python3 -c "
import socket; s=socket.socket(socket.AF_UNIX)
try: s.connect(\"\\0envara-abstract-a\"); print(\"abstract socket of a: REACHABLE\")
except OSError as e: print(\"abstract socket of a:\", e.strerror)"'
$E exec b 'unshare -Urm sh -c "mount -t proc proc /proc 2>&1 && ls /proc | grep -c ^[0-9]" | sed "s/^/new userns proc mount: /"'
$E exec b 'unshare -Urmpf --mount-proc sh -c "ls /proc | grep -c ^[0-9]" 2>&1 | sed "s/^/new userns+pidns visible pids: /"'
$E exec b 'unshare -Urn sh -c "ip -br link 2>/dev/null || cat /proc/net/dev | tail -n +3 | cut -d: -f1" 2>&1 | tr -s " \n" " " | sed "s/^/new userns+netns interfaces: /"; echo'
$E exec b 'nsenter --net=/run/netns/env-a true 2>&1 | head -1 | sed "s/^/nsenter into a: /"; ls /run/netns 2>&1 | head -2'
$E exec b 'echo "cgroup.procs readable pids: $(cat /sys/fs/cgroup/cgroup.procs 2>/dev/null | wc -l)"; cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null'
sleep 2

say "3e. close the last terminal of a: everything of a goes, b keeps working"
$E exec a 'nohup sleep 1000 >/dev/null 2>&1 & setsid sh -c "sleep 1000" & echo daemons started'
sleep 1
echo "a processes before: $(pgrep -U 2001 | wc -l)"
$E down a
sleep 1
echo "a processes after: $(pgrep -U 2001 | wc -l)"
echo "netns left: $(ip netns list | tr '\n' ' ')"
echo "mihomo instances: $(pgrep -f /opt/envara/mihomo | wc -l)"
echo "relays: $(pgrep -f 'TCP-LISTEN:1080' | wc -l)"
echo "envtun0 left in root namespace: $(ip -br link | grep -c envtun0)"
printf 'b still works: '; $E exec b 'curl -s -m 10 http://site.test/after'

$E down b
sleep 2; kill $DUMP 2>/dev/null; sleep 0.5
say "world saw non-HTTP packets (UDP/DNS/ICMP from environments)"
grep -v 'ARP\|IP6\|^$' /tmp/world-other.txt | head -5; echo "count: $(grep -v 'ARP\|IP6' /tmp/world-other.txt | grep -c .)"
