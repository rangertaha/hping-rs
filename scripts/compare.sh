#!/bin/sh
# Runs hping3 and hping-rs with the same arguments on the test network from
# tests/testnet.sh and compares stdout, stderr and exit codes. Everything
# runs inside a throwaway user, network and mount namespace (unshare -rnm),
# where you're root, so hping3 works without sudo and no packet reaches a
# real interface.
#
# Usage: scripts/compare.sh [path/to/hping-rs]
#   HPING3   the hping3 to compare with (default: hping3, or /usr/sbin/hping3)
#   VERBOSE  set to 1 to print both outputs for every case that differs
# Exit status is 1 if a case differs that isn't listed as a known difference.

set -u

RS=${1:-target/release/hping-rs}
HPING3=${HPING3:-$(command -v hping3 || echo /usr/sbin/hping3)}

if [ "${HPING_COMPARE_NS:-}" != 1 ]; then
    [ -x "$HPING3" ] || { echo "hping3 is not installed" >&2; exit 2; }
    [ -x "$RS" ] || { echo "$RS not found, run make build" >&2; exit 2; }
    RS=$(realpath "$RS")
    here=$(dirname "$(realpath "$0")")
    export HPING_COMPARE_NS=1 HPING3
    exec unshare -rnm sh "$here/../tests/testnet.sh" sh "$0" "$RS"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
printf 'hello file data\n' > "$tmp/data.txt"

# Known, intended differences (see README). They don't fail the run.
known=""
# hping3 falls back to lo for an interface it can't find; hping-rs stops.
known="$known|-n -S -p 80 -c 1 -I nosuch0 192.0.2.10"
# Usage errors are worded differently (and hping3 prints them on stdout).
known="$known|-n -S -p 80 -c 1|-n -S -p 80 -c 1 --bogus 192.0.2.10"
# The version text.
known="$known|-v"
# hping3 3.0.0-alpha-2 aborts with "buffer overflow detected" in scan mode.
known="$known|-8 79-86 -S 192.0.2.10|-8 79-86 -S -V 192.0.2.10"
# hping3 shows 1.2.3.4 as the first record route entry.
known="$known|-n -1 -c 1 -G 192.0.2.10"
# With -k, hping3 matches every reply to the first packet (DUP!, rtt from
# the first packet); hping-rs matches each reply to its own packet.
known="$known|-n -S -p +80 -c 3 -s 5000 -k 192.0.2.10"
# -V: hping3 shows the TCP checksum with its bytes swapped.
known="$known|-n -V -S -p 80 -c 1 192.0.2.10"
# hping3 shows DF on a reply fragment that has only MF set (tcpdump agrees
# with hping-rs).
known="$known|-n -1 -c 1 -d 1600 192.0.2.10"
# hping-rs refuses intervals under u10000.
known="$known|-n -1 -c 3 -i u1000 192.0.2.10"

# Masks what changes from run to run: round trip times, IP ids, random
# source ports, timestamps and TCP sequence numbers, and the hex dumps that
# hold them. hping3's "get hostname..." and backspaces are dropped (on a
# terminal they leave "from ip=X name=Y"), and so are its memlockall
# warnings and the program name in messages.
bs=$(printf '\b')
norm() {
    sed -E \
        -e "s/ get hostname\.\.\.[$bs ]*/ /" \
        -e '/^\[main\] memlockall\(\)/d' \
        -e "/^Warning: can't disable memory paging!/d" \
        -e 's#^(hping3|hping-rs): ##' \
        -e 's#(rtt|hoprtt|tsrtt)=[0-9.]+#\1=T#g' \
        -e 's#( id)=[-+]?[0-9]+#\1=N#g' \
        -e 's#^status=0 port=[0-9]+#status=0 port=P#' \
        -e 's#Originate=[0-9]+ Receive=[0-9]+ Transmit=[0-9]+#Originate=T Receive=T Transmit=T#' \
        -e 's#tcpts=[0-9]+#tcpts=T#' \
        -e 's#System uptime seems: .*#System uptime seems: T#' \
        -e 's#^seq=[0-9]+ ack=[0-9]+ #seq=S ack=A #' \
        -e 's#^ *[0-9]+ \+[0-9]+$#SEQ +DIFF#' \
        -e 's#^round-trip min/avg/max = .*#round-trip min/avg/max = T#' \
        -e 's#^\t\t.+#\t\tDUMP#'
}

same=0
known_diff=0
diff_count=0

run_case() {
    args=$1
    # shellcheck disable=SC2086
    "$HPING3" $args >"$tmp/a.out" 2>"$tmp/a.err"; a=$?
    # shellcheck disable=SC2086
    "$RS" $args >"$tmp/b.out" 2>"$tmp/b.err"; b=$?
    norm <"$tmp/a.out" >"$tmp/a.n"; norm <"$tmp/b.out" >"$tmp/b.n"
    norm <"$tmp/a.err" >"$tmp/a.en"; norm <"$tmp/b.err" >"$tmp/b.en"

    status=same
    if [ "$a" != "$b" ] || ! cmp -s "$tmp/a.n" "$tmp/b.n" || ! cmp -s "$tmp/a.en" "$tmp/b.en"; then
        status=differs
    fi
    case "$known|" in
        *"|$args|"*) [ $status = differs ] && status="differs (known)" ;;
    esac
    case $status in
        same) same=$((same + 1)) ;;
        differs) diff_count=$((diff_count + 1)) ;;
        *) known_diff=$((known_diff + 1)) ;;
    esac
    printf '%-17s %s\n' "$status" "$(echo "$args" | sed "s#$tmp/##g")"
    if [ "$status" = differs ] || { [ "$status" != same ] && [ "${VERBOSE:-0}" = 1 ]; }; then
        echo "  exit: hping3 $a, hping-rs $b"
        diff -u "$tmp/a.n" "$tmp/b.n" | sed -e '1,2d' -e 's/^/  /'
        diff -u "$tmp/a.en" "$tmp/b.en" | sed -e '1,2d' -e 's/^/  /'
    fi
}

# TCP: open, closed, dropped and rejected ports.
run_case "-S -p 80 -c 2 -i u100000 192.0.2.10"
run_case "-S -p 81 -c 1 192.0.2.10"
run_case "-S -p 82 -c 1 192.0.2.10"
run_case "-S -p 83 -c 1 192.0.2.10"
run_case "-S -p 84 -c 1 192.0.2.10"
run_case "-n -S -p 85 -c 1 192.0.2.10"
run_case "-n -S -p 86 -c 1 192.0.2.10"
run_case "-c 1 192.0.2.10"
run_case "-n -SA -p 80 -c 1 192.0.2.10"
run_case "-n -S -R -c 1 192.0.2.10"
run_case "-n -F -S -U -c 1 192.0.2.10"
run_case "-n -F -P -U -X -Y -R -A -p 80 -c 1 192.0.2.10"
run_case "-n -V -S -p 80 -c 1 192.0.2.10"
run_case "-n -V -S -p 83 -c 1 192.0.2.10"
run_case "-n -q -S -p 80 -c 2 -i u100000 192.0.2.10"
run_case "-n -Q -S -p 80 -c 3 -i u100000 192.0.2.10"
run_case "-n -S -p 80 -c 2 --tcp-timestamp 192.0.2.10"
run_case "-n -S -p ++79 -c 3 -s 5000 -i u100000 192.0.2.10"
run_case "-n -S -p +80 -c 3 -s 5000 -k 192.0.2.10"
run_case "-n -S -p 80 -c 1 --tcpexitcode 192.0.2.10"
run_case "-n -S -p 81 -c 1 --tcpexitcode 192.0.2.10"
run_case "-n -S -p 80 -c 1 -t 5 -N 1234 -w 1000 -M 100 -L 5 -o 10 --tcp-mss 1000 192.0.2.10"
run_case "-n -S -p 80 -c 1 -O 7 192.0.2.10"
run_case "-n -S -p 80 -c 1 -b 192.0.2.10"
run_case "-n -S -p 80 -c 1 -a 192.0.2.2 192.0.2.10"
run_case "-n -S -p 80 -c 1 -I probe0 192.0.2.10"
run_case "-n -S -p 80 -c 1 h10.test"
# UDP.
run_case "-2 -p 53 -c 1 192.0.2.10"
run_case "-n -2 -p 53 -c 1 -s 3000 192.0.2.10"
run_case "-n -2 -p 54 -c 1 192.0.2.10"
run_case "-n -2 -p 55 -c 1 192.0.2.10"
run_case "-n -2 -p 7 -c 2 -d 4 -i u100000 192.0.2.10"
run_case "-n -V -2 -p 7 -c 1 192.0.2.10"
run_case "-n -2 -c 1 -e abc -p 53 192.0.2.10"
run_case "-n -2 -c 1 -p 53 -j 192.0.2.10"
# ICMP.
run_case "-1 -c 2 -i u100000 192.0.2.10"
run_case "-n -V -1 -c 1 192.0.2.10"
run_case "-n -1 --icmp-ts -c 1 192.0.2.10"
run_case "-n -1 -C 13 -V -c 1 192.0.2.10"
run_case "-n --icmp-addr -c 1 192.0.2.10"
run_case "-n -1 -c 1 -C 3 192.0.2.10"
run_case "-n -1 -c 1 -C 5 -K 1 192.0.2.10"
run_case "-n -1 -c 3 -r -i u100000 192.0.2.10"
run_case "-n -1 -c 1 -W 192.0.2.10"
run_case "-n -1 -c 1 -G 192.0.2.10"
run_case "-n -1 -c 1 -d 20 -e SIGN -j -J 192.0.2.10"
run_case "-n -1 -c 1 -E $tmp/data.txt -d 16 192.0.2.10"
run_case "-n -1 -c 3 -i u1000 192.0.2.10"
# Raw IP.
run_case "-n -0 -H 253 -c 1 192.0.2.10"
run_case "-n -0 -H 47 -c 1 192.0.2.10"
run_case "-n -0 -H 6 -c 1 -d 20 192.0.2.10"
# Path MTU and fragments.
run_case "-n -1 -c 2 -y -d 1200 -i u100000 203.0.113.10"
run_case "-n -1 -c 1 -y -d 900 203.0.113.10"
run_case "-n -1 -c 1 -d 1600 192.0.2.10"
run_case "-n -1 -c 1 -f -d 100 192.0.2.10"
run_case "-n -1 -c 1 -m 64 -d 100 192.0.2.10"
run_case "-n -1 -c 1 -x 192.0.2.10"
# Traceroute.
run_case "-T -S -p 80 -c 4 -i u200000 203.0.113.10"
run_case "-T -n -S -p 80 -c 4 -i u200000 --tr-stop 203.0.113.10"
run_case "-T -n -S -p 80 -c 3 -i u200000 --tr-no-rtt 203.0.113.10"
run_case "-T -n -1 -c 3 -t 2 -i u200000 --tr-keep-ttl 203.0.113.10"
run_case "-n -1 -c 1 -t 1 203.0.113.10"
run_case "-n -0 -H 17 -c 1 -t 1 203.0.113.10"
# Scan mode.
run_case "-8 79-86 -S 192.0.2.10"
run_case "-8 79-86 -S -V 192.0.2.10"
# Errors.
run_case "-n -S -p 80 -c 1 -I nosuch0 192.0.2.10"
run_case "-n -S -p 80 -c 1 nosuch.invalid"
run_case "-n -S -p 80 -c 1 --bogus 192.0.2.10"
run_case "-n -S -p 80 -c 1"
run_case "-v"

echo
total=$((same + known_diff + diff_count))
echo "$same same, $known_diff known differences, $diff_count unexpected differences ($total cases, firewall: $FIREWALL)"
[ "$diff_count" = 0 ]
