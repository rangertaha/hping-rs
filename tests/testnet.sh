#!/bin/sh
# Builds a small test network inside a throwaway network namespace and runs
# "$@" in it. Run it as `unshare -rnm sh tests/testnet.sh CMD...`, never on
# its own: it expects a fresh namespace where it is root, so no host
# interface is touched and nothing can reach the internet.
#
#   probe0  192.0.2.1/24 and 192.0.2.2/24, the interface hping-rs sends from
#   br0     a bridge joining probe0, h10 and r1
#
#   h10     192.0.2.10    TCP 80 open (a listener), 81 closed, UDP 7 echoes
#                         what it gets, and a
#                         firewall (nftables, else iptables):
#                           tcp 82  drop
#                           tcp 83  reject with ICMP admin prohibited
#                           tcp 84  reject with a TCP reset
#                           udp 54  drop
#                           udp 55  reject with ICMP admin prohibited
#                           tcp 85  reject with ICMP host prohibited
#                           tcp 86  reject with ICMP net unreachable
#                         UDP 53 is closed, so it gets ICMP port unreachable.
#   r1      192.0.2.254 and 198.51.100.1, a router
#   r2      198.51.100.2 and 203.0.113.1, a second router. The r1-r2 link
#           has an MTU of 1000.
#   h3      203.0.113.10, three hops away, TCP 80 open
#
# Each host and router is its own network namespace (unshare -n) joined by
# veth pairs. The addresses are from the documentation ranges (RFC 5737).
# FIREWALL is set to nft, iptables or none for the command, and /etc/hosts
# is replaced inside the mount namespace (if there is one) so 192.0.2.10 is
# h10.test.
set -eu

[ "$(id -u)" = 0 ] || { echo "testnet.sh: run it inside unshare -rn" >&2; exit 2; }
# A fresh namespace has no interface up. Refuse to run anywhere else.
if ip -o link show up | grep -qv ': lo:'; then
    echo "testnet.sh: this namespace has interfaces up, refusing" >&2
    exit 2
fi
command -v python3 >/dev/null || { echo "testnet.sh: needs python3 for the TCP listeners" >&2; exit 2; }

PIDS=
cleanup() { [ -z "$PIDS" ] || kill $PIDS 2>/dev/null || true; }
trap cleanup EXIT

self_ns=$(readlink /proc/self/ns/net)

# node NAME: starts a process in a new network namespace and sets $pid.
node() {
    unshare -n sleep 3600 &
    pid=$!
    PIDS="$PIDS $pid"
    while [ "$(readlink /proc/$pid/ns/net 2>/dev/null)" = "$self_ns" ]; do sleep 0.01; done
    eval "pid_$1=$pid"
    at "$1" "ip link set lo up
        echo 0 > /proc/sys/net/ipv4/icmp_ratelimit
        # Timestamps without the random offset, which newer kernels pick per
        # connection, so the clock rate and uptime can be worked out.
        echo 2 > /proc/sys/net/ipv4/tcp_timestamps"
}

# at NAME SCRIPT: runs SCRIPT in the namespace of NAME.
at() {
    eval "p=\$pid_$1"
    nsenter -t "$p" -n sh -c "$2"
}

# veth A IFA B IFB [MTU]: a veth pair between two namespaces.
veth() {
    ip link add "$2" type veth peer name "$4"
    eval "pa=\$pid_$1; pb=\$pid_$3"
    ip link set "$2" netns "$pa"
    ip link set "$4" netns "$pb"
    if [ -n "${5:-}" ]; then
        at "$1" "ip link set $2 mtu $5"
        at "$3" "ip link set $4 mtu $5"
    fi
}

# listen NAME ADDRESS PORT: a TCP listener, waits until it is up.
listen() {
    at "$1" "python3 -c '
import socket, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((\"$2\", $3))
s.listen(64)
while True:
    time.sleep(3600)
' >/dev/null 2>&1 &"
    hex=$(printf '%04X' "$3")
    i=0
    while ! at "$1" "grep -q ':$hex 00000000:0000 0A' /proc/net/tcp" && [ $i -lt 500 ]; do
        sleep 0.01
        i=$((i + 1))
    done
}

ip link set lo up
echo 0 > /proc/sys/net/ipv4/icmp_ratelimit
ip link add br0 type bridge
ip link set br0 up
ip link add probe0 type veth peer name probe0p
ip link set probe0p master br0 up
ip link set probe0 address 02:00:00:00:00:01
ip addr add 192.0.2.1/24 dev probe0
ip addr add 192.0.2.2/24 dev probe0
ip link set probe0 up

node h10
ip link add h10 type veth peer name h10p
ip link set h10p master br0 up
ip link set h10 netns "$pid_h10"
at h10 "ip addr add 192.0.2.10/24 dev h10 && ip link set h10 up"

node r1
ip link add r1a type veth peer name r1ap
ip link set r1ap master br0 up
ip link set r1a netns "$pid_r1"
node r2
node h3
veth r1 r1b r2 r2a 1000
veth r2 r2b h3 h3a
at r1 "ip addr add 192.0.2.254/24 dev r1a && ip link set r1a up
    ip addr add 198.51.100.1/24 dev r1b && ip link set r1b up
    ip route add 203.0.113.0/24 via 198.51.100.2
    echo 1 > /proc/sys/net/ipv4/ip_forward"
at r2 "ip addr add 198.51.100.2/24 dev r2a && ip link set r2a up
    ip addr add 203.0.113.1/24 dev r2b && ip link set r2b up
    ip route add default via 198.51.100.1
    echo 1 > /proc/sys/net/ipv4/ip_forward"
at h3 "ip addr add 203.0.113.10/24 dev h3a && ip link set h3a up
    ip route add default via 203.0.113.1"
ip route add 198.51.100.0/24 via 192.0.2.254
ip route add 203.0.113.0/24 via 192.0.2.254

listen h10 192.0.2.10 80
at h10 "python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((\"192.0.2.10\", 7))
while True:
    d, a = s.recvfrom(65535)
    s.sendto(d, a)
' >/dev/null 2>&1 &"
i=0
while ! at h10 "grep -q ':0007 00000000:0000 07' /proc/net/udp" && [ $i -lt 500 ]; do
    sleep 0.01
    i=$((i + 1))
done
listen h3 203.0.113.10 80

FIREWALL=none
if command -v nft >/dev/null && at h10 "nft -f - 2>/dev/null <<'EOF'
table inet fw {
    chain input {
        type filter hook input priority 0; policy accept;
        tcp dport 82 drop
        tcp dport 83 reject with icmp type admin-prohibited
        tcp dport 84 reject with tcp reset
        udp dport 54 drop
        udp dport 55 reject with icmp type admin-prohibited
        tcp dport 85 reject with icmp type host-prohibited
        tcp dport 86 reject with icmp type net-unreachable
    }
}
EOF"; then
    FIREWALL=nft
elif command -v iptables >/dev/null && at h10 "
        iptables -A INPUT -p tcp --dport 82 -j DROP &&
        iptables -A INPUT -p tcp --dport 83 -j REJECT --reject-with icmp-admin-prohibited &&
        iptables -A INPUT -p tcp --dport 84 -j REJECT --reject-with tcp-reset &&
        iptables -A INPUT -p udp --dport 54 -j DROP &&
        iptables -A INPUT -p udp --dport 55 -j REJECT --reject-with icmp-admin-prohibited &&
        iptables -A INPUT -p tcp --dport 85 -j REJECT --reject-with icmp-host-prohibited &&
        iptables -A INPUT -p tcp --dport 86 -j REJECT --reject-with icmp-net-unreachable" 2>/dev/null; then
    FIREWALL=iptables
fi
export FIREWALL

if [ -n "${TMPDIR:-}" ] && [ -d "$TMPDIR" ]; then hosts_dir=$TMPDIR; else hosts_dir=/tmp; fi
hosts=$(mktemp "$hosts_dir/testnet-hosts.XXXXXX")
printf '127.0.0.1\tlocalhost\n192.0.2.10\th10.test\n192.0.2.254\tr1.test\n' > "$hosts"
mount --bind "$hosts" /etc/hosts 2>/dev/null || true
rm -f "$hosts"

# Wait until probe0 can send.
i=0
while ! ip link show probe0 | grep -q 'state UP' && [ $i -lt 100 ]; do sleep 0.01; i=$((i + 1)); done

rc=0
"$@" || rc=$?
exit $rc
