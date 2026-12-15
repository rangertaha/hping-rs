# hping-rs

[![Build](https://github.com/rangertaha/hping-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/hping-rs/actions/workflows/release.yml) [![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/hping-rs/coverage.json)](https://rangertaha.github.io/hping-rs/) [![Release](https://img.shields.io/github/v/release/rangertaha/hping-rs)](https://github.com/rangertaha/hping-rs/releases/latest) [![crates.io](https://img.shields.io/crates/v/hping-rs.svg)](https://crates.io/crates/hping-rs) [![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/hping-rs/) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org) [![Dependencies](https://deps.rs/repo/github/rangertaha/hping-rs/status.svg)](https://deps.rs/repo/github/rangertaha/hping-rs) [![Downloads](https://img.shields.io/github/downloads/rangertaha/hping-rs/total)](https://github.com/rangertaha/hping-rs/releases) [![Stars](https://img.shields.io/github/stars/rangertaha/hping-rs)](https://github.com/rangertaha/hping-rs/stargazers)

A Rust rewrite of hping3 for Linux. Crafts TCP, UDP, ICMP and raw IP packets and shows the replies, for testing your own firewalls, path MTU and network paths.

* TCP probes with any flags, ports that go up per packet or per reply, window, sequence numbers, MSS and timestamp options
* UDP, ICMP (echo, timestamp, address mask and others) and raw IP modes
* Traceroute over TCP, UDP, ICMP or raw IP, and a port scan mode
* Path MTU tests with the don't fragment flag, and fragments of your own size
* Builds and parses the IPv4, TCP, UDP and ICMP headers itself, on raw sockets
* hping3's options and output format, and JSON output

Only send packets to networks and hosts you own or are allowed to test. hping-rs is for checking that your firewall rules, MTUs and routes do what you think. It sends at most one packet every 10 ms, and leaves out hping3's flood mode and source address spoofing.

![hping-rs -T -S -p 80 -c 4 --fast 203.0.113.10](docs/images/usage.png)

## Requirements

* Linux
* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer to build it

hping-rs sends on a raw IP socket and reads replies on a packet socket, which need CAP_NET_RAW. Run it as root, or give the binary the capability once (the .deb and .rpm packages do this on install):

```bash
sudo setcap cap_net_raw+ep /usr/bin/hping-rs
```

It drops every capability as soon as the sockets are open.

## Installation

From the [Releases](https://github.com/rangertaha/hping-rs/releases) page, install the .deb or .rpm for x86_64 or aarch64. Both hold a static binary, so they install on any distribution release, and both run `setcap cap_net_raw+ep /usr/bin/hping-rs` after install if `setcap` is available.

```bash
sudo apt install ./hping-rs_0.1.0-1_amd64.deb      # or _arm64.deb
sudo dnf install ./hping-rs-0.1.0-1.x86_64.rpm     # or .aarch64.rpm
```

The packages install the man page and bash, zsh and fish completions. There's also a static musl tarball for each architecture with the same files.

With cargo:

```bash
cargo install hping-rs --locked
sudo setcap cap_net_raw+ep ~/.cargo/bin/hping-rs
```

From source:

```bash
git clone https://github.com/rangertaha/hping-rs
cd hping-rs
make build          # target/release/hping-rs
make deb rpm        # packages, needs cargo-deb and cargo-generate-rpm
```

## Usage

```
hping-rs [OPTIONS] HOST
```

The default mode is TCP to port 0 with no flags set, like hping3. `-2` is UDP, `-1` ICMP, `-0` raw IP, `-8` a port scan and `-T` traceroute. Packets go out one a second; `-i` takes seconds or `uX` for microseconds, down to `u10000` (10 ms). `--fast` is 10 a second and `--faster` 100 a second, the most hping-rs sends. A run stops after 5 packets (30 in traceroute mode) unless `-c` says otherwise, or at Ctrl-C, and then prints the statistics. The interface and source address come from the route to the host; `-I` picks an interface.

Every example here was run on the test network the tests build in a network namespace (`tests/testnet.sh`): `probe0` with 192.0.2.1, a host 192.0.2.10 (h10.test) with a web server on port 80 and a firewall, and two routers in front of 203.0.113.10. The link between the routers has an MTU of 1000.

A SYN to an open port gets a SYN+ACK, and to a closed port a RST+ACK:

```
$ hping-rs -S -p 80 -c 3 --fast 192.0.2.10
HPING 192.0.2.10 (probe0 192.0.2.10): S set, 40 headers + 0 data bytes
len=44 ip=192.0.2.10 ttl=64 DF id=0 sport=80 flags=SA seq=0 win=64240 rtt=0.1 ms
len=44 ip=192.0.2.10 ttl=64 DF id=0 sport=80 flags=SA seq=1 win=64240 rtt=0.1 ms
len=44 ip=192.0.2.10 ttl=64 DF id=0 sport=80 flags=SA seq=2 win=64240 rtt=0.1 ms

--- 192.0.2.10 hping statistic ---
3 packets transmitted, 3 packets received, 0% packet loss
round-trip min/avg/max = 0.1/0.1/0.1 ms

$ hping-rs -S -p 81 -c 1 192.0.2.10
HPING 192.0.2.10 (probe0 192.0.2.10): S set, 40 headers + 0 data bytes
len=40 ip=192.0.2.10 ttl=64 DF id=0 sport=81 flags=RA seq=0 win=0 rtt=0.1 ms

--- 192.0.2.10 hping statistic ---
1 packets transmitted, 1 packets received, 0% packet loss
round-trip min/avg/max = 0.1/0.1/0.1 ms
```

`seq` is the packet a reply belongs to: the source port goes up by one for each packet (from `-s`, random by default), and the reply's destination port says which one it answers. `-k` keeps the source port. `-p ++79` raises the destination port for each packet, and `-p +79` for each reply. The flags are `-S` SYN, `-A` ACK, `-F` FIN, `-R` RST, `-P` PUSH, `-U` URG, `-X` and `-Y` the two bits above URG. `-V` adds the IP and TCP fields hping3 shows, `-q` leaves out the reply lines, and `-Q` shows only the replies' sequence numbers.

ICMP mode sends echo requests, `--icmp-ts` timestamp requests and `--icmp-addr` address mask requests; `-C` and `-K` set any type and code:

```
$ hping-rs -1 -c 2 --fast 192.0.2.10
HPING 192.0.2.10 (probe0 192.0.2.10): icmp mode set, 28 headers + 0 data bytes
len=28 ip=192.0.2.10 ttl=64 id=24600 icmp_seq=0 rtt=0.1 ms
len=28 ip=192.0.2.10 ttl=64 id=24613 icmp_seq=1 rtt=0.1 ms

--- 192.0.2.10 hping statistic ---
2 packets transmitted, 2 packets received, 0% packet loss
round-trip min/avg/max = 0.1/0.1/0.1 ms

$ hping-rs --icmp-ts -c 1 192.0.2.10
HPING 192.0.2.10 (probe0 192.0.2.10): icmp mode set, 28 headers + 0 data bytes
len=40 ip=192.0.2.10 ttl=64 id=24624 icmp_seq=0 rtt=0.1 ms
ICMP timestamp: Originate=63616676 Receive=63616676 Transmit=63616676
ICMP timestamp RTT tsrtt=0
```

Traceroute mode starts at TTL 1 (or `-t`) and raises it each time a router answers with time exceeded, so it works with whatever protocol and port your firewall lets through. `--tr-stop` stops at the first reply that isn't from a router, `--tr-keep-ttl` keeps watching one hop and `--tr-no-rtt` leaves out the hop times:

```
$ hping-rs -T -S -p 80 -c 4 --fast 203.0.113.10
HPING 203.0.113.10 (probe0 203.0.113.10): S set, 40 headers + 0 data bytes
hop=1 TTL 0 during transit from ip=192.0.2.254 name=r1.test
hop=1 hoprtt=0.1 ms
hop=2 TTL 0 during transit from ip=198.51.100.2 name=UNKNOWN
hop=2 hoprtt=0.1 ms
len=44 ip=203.0.113.10 ttl=62 DF id=0 sport=80 flags=SA seq=2 win=64240 rtt=0.1 ms
len=44 ip=203.0.113.10 ttl=62 DF id=0 sport=80 flags=SA seq=3 win=64240 rtt=0.1 ms

--- 203.0.113.10 hping statistic ---
4 packets transmitted, 4 packets received, 0% packet loss
round-trip min/avg/max = 0.1/0.1/0.1 ms
```

`-n` skips the name lookups. For path MTU tests, `-y` sets the don't fragment flag and `-d` the data size. A router whose next link is too small says so:

```
$ hping-rs -1 -n -y -d 1200 -c 1 203.0.113.10
HPING 203.0.113.10 (probe0 203.0.113.10): icmp mode set, 28 headers + 1200 data bytes
ICMP Fragmentation Needed/DF set from ip=192.0.2.254

--- 203.0.113.10 hping statistic ---
1 packets transmitted, 1 packets received, 0% packet loss
round-trip min/avg/max = 0.0/0.0/0.0 ms

$ hping-rs -1 -n -y -d 900 -c 1 203.0.113.10
HPING 203.0.113.10 (probe0 203.0.113.10): icmp mode set, 28 headers + 900 data bytes
len=928 ip=203.0.113.10 ttl=62 id=30456 icmp_seq=0 rtt=0.1 ms
```

`-f` splits packets into fragments of 16 bytes of data, `-m` sets another size, `-x` sets the more fragments flag and `-g` the fragment offset. Packets bigger than the interface's MTU are split at the MTU unless `-y` is set. `-G` adds the record route option and prints the route each reply took, `-t` sets the TTL, `-N` the IP id, `-o` the type of service (hex) and `-a` the source address, which has to be one of the machine's own.

`-d`, `-e` and `-E` set the data: its size, a signature at the start and a file to fill it from; the rest is `X` bytes. `-j` and `-J` dump each reply in hex and as text, `-r` shows how the IP id changed from the last reply and `-W` swaps its bytes. `--tcp-mss` and `--tcp-timestamp` add TCP options; with the timestamp, hping-rs guesses the other side's clock rate:

```
$ hping-rs -n -S -p 80 -c 2 --fast --tcp-timestamp 192.0.2.10
HPING 192.0.2.10 (probe0 192.0.2.10): S set, 40 headers + 0 data bytes
len=56 ip=192.0.2.10 ttl=64 DF id=0 sport=80 flags=SA seq=0 win=65160 rtt=0.1 ms
  TCP timestamp: tcpts=3692193657

len=56 ip=192.0.2.10 ttl=64 DF id=0 sport=80 flags=SA seq=1 win=65160 rtt=0.1 ms
  TCP timestamp: tcpts=3692193757
  HZ seems hz=1000
  System uptime seems: 42 days, 17 hours, 36 minutes, 33 seconds
```

`--json` prints one JSON document when the run is done. The `format` field changes only if the layout changes in a way that breaks readers:

```
$ hping-rs --json -S -p 80 -c 1 192.0.2.10
{
  "format": 1,
  "version": "0.1.0",
  "host": "192.0.2.10",
  "address": "192.0.2.10",
  "interface": "probe0",
  "source": "192.0.2.1",
  "mode": "tcp",
  "flags": "S",
  "replies": [
    {
      "type": "tcp",
      "ip": "192.0.2.10",
      "len": 44,
      "ttl": 64,
      "df": true,
      "id": 0,
      "tos": 0,
      "seq": 0,
      "sport": 80,
      "flags": "SA",
      "win": 64240,
      "tcp_seq": 3777771280,
      "tcp_ack": 2030199255,
      "rtt_ms": 0.088,
      "dup": false
    }
  ],
  "statistics": {
    "transmitted": 1,
    "received": 1,
    "loss_percent": 0,
    "rtt_min_ms": 0.088,
    "rtt_avg_ms": 0.088,
    "rtt_max_ms": 0.088
  }
}
```

Reply lines go to stdout and the statistics to stderr, as in hping3. The exit code is 0 if any reply came back, and 1 if none did or on errors. With `--tcpexitcode` it's the TCP flags of the last reply (18 for SYN+ACK, 20 for RST+ACK).

## Firewall testing examples

The host 192.0.2.10 on the test network has these nftables rules:

```
tcp dport 82 drop
tcp dport 83 reject with icmp type admin-prohibited
tcp dport 84 reject with tcp reset
udp dport 54 drop
udp dport 55 reject with icmp type admin-prohibited
```

A dropped port gets no answer at all, and the exit code is 1:

```
$ hping-rs -S -p 82 -c 2 --fast 192.0.2.10
HPING 192.0.2.10 (probe0 192.0.2.10): S set, 40 headers + 0 data bytes

--- 192.0.2.10 hping statistic ---
2 packets transmitted, 0 packets received, 100% packet loss
round-trip min/avg/max = 0.0/0.0/0.0 ms
```

A port rejected with ICMP shows which ICMP error came back. A reject with a TCP reset (port 84) looks the same as a closed port:

```
$ hping-rs -S -p 83 -c 1 192.0.2.10
HPING 192.0.2.10 (probe0 192.0.2.10): S set, 40 headers + 0 data bytes
ICMP Packet filtered from ip=192.0.2.10 name=h10.test
```

UDP to a closed port gets a port unreachable from the host's stack, and to a dropped port nothing:

```
$ hping-rs -2 -p 53 -c 1 192.0.2.10
HPING 192.0.2.10 (probe0 192.0.2.10): udp mode set, 28 headers + 0 data bytes
ICMP Port Unreachable from ip=192.0.2.10 name=h10.test
status=0 port=1847 seq=0

$ hping-rs -2 -p 54 -c 1 192.0.2.10
HPING 192.0.2.10 (probe0 192.0.2.10): udp mode set, 28 headers + 0 data bytes

--- 192.0.2.10 hping statistic ---
1 packets transmitted, 0 packets received, 100% packet loss
round-trip min/avg/max = 0.0/0.0/0.0 ms
```

The scan mode goes through a list of ports, one every 10 ms by default, and shows the open ones (`-V` shows every reply). Ports that were dropped or rejected with ICMP are listed at the end; `--json` tells them apart (`no-reply` and `filtered`):

```
$ hping-rs -8 79-86 -S 192.0.2.10
Scanning 192.0.2.10 (192.0.2.10), port 79-86
8 ports to scan, use -V to see all the replies
+----+-----------+---------+---+-----+-----+-----+
|port| serv name |  flags  |ttl| id  | win | len |
+----+-----------+---------+---+-----+-----+-----+
   80 http       : .S..A...  64     0 64240    44
Not responding ports: (82 ) (83 ) (85 ) (86 ) 
```

Port lists take single ports, ranges, `all`, `known` (the ports in /etc/services) and `!` to leave a group out: `-8 '1-1024,!known'`.

More checks that are useful on your own firewall:

```bash
hping-rs -A -p 80 -c 3 HOST          # a stray ACK: a stateful firewall drops it, a stateless one lets it through (RST back)
hping-rs -F -P -U -p 80 -c 3 HOST    # FIN+PUSH+URG ("xmas"): should be dropped
hping-rs -S -p 22 -a ADDR -c 3 HOST  # from a second address of yours, for rules by source
hping-rs -2 -p 161 -c 3 HOST         # is SNMP reachable?
hping-rs -T -S -p 443 HOST           # which hop drops HTTPS
hping-rs -1 -y -d 1472 -c 1 HOST     # does a full 1500 byte packet get through without fragmenting
```

The refused options say why:

```
$ hping-rs --flood 192.0.2.10
hping-rs: --flood isn't supported. hping-rs sends at most one packet every 10 ms (-i u10000, or --faster): it's for testing firewalls and paths you own, not for load or denial of service tests

$ hping-rs -a 198.51.100.7 192.0.2.10
hping-rs: -a 198.51.100.7 isn't an address of this machine. hping-rs only sends from addresses of its own interfaces: spoofing other hosts isn't supported
```

## Compared with hping3

hping-rs takes hping3's options with the same letters and long names and prints the same lines, so scripts that read hping3's output work with it.

`scripts/compare.sh` (or `make compare`) runs hping3 3.0.0-alpha-2 and hping-rs with the same arguments on the test network, inside a throwaway network namespace where hping3 runs as root without sudo, and compares stdout, stderr and exit codes. Round trip times, IP ids, random source ports, timestamps, TCP sequence numbers and the hex dumps that hold them are masked. hping3's name lookup progress ("get hostname..." and backspaces) and its memlockall warnings are dropped. Last run: 59 of 70 cases the same (84%), 11 known differences (listed below) and none unexpected. The full list of cases is in the [docs](https://rangertaha.github.io/hping-rs/comparison.html).

Left out on purpose, since they're for attacking networks rather than testing your own:

* `--flood`, and intervals under 10 ms. `--faster` is 100 packets a second (hping3's is `-i u1`), `--fast` 10 a second.
* `--rand-source`, and `-a` with an address that isn't on a local interface: replies to a spoofed address go to someone else, so they can't show you anything about your own firewall.
* `--rand-dest`.
* Without `-c`, hping3 sends until it's stopped; hping-rs stops after 5 packets (30 in traceroute mode), so a forgotten run doesn't keep sending.

Not there, since they're for other things than testing firewalls and paths: listen mode and file transfer (`-9`, `-B`, `-u`), Ctrl+Z to change the TTL or port (`-z`, `-Z`), source routing (`--lsrr`, `--ssrr`), `--icmp-ipver`, `--icmp-iphlen`, `--icmp-iplen`, `--icmp-ipid`, `--icmp-ipproto`, `--icmp-cksum`, `--apd-send` and the Tcl scripting. They stop with an error that says so.

Differences:

* Errors start with `hping-rs:` and are worded differently. Usage errors go to stderr.
* `-I` with an interface that doesn't exist stops with an error; hping3 uses `lo`.
* `-V` shows the TCP checksum as it is on the wire; hping3 swaps its bytes.
* A reply fragment is shown with `DF` only if the flag is set. hping3 shows `DF` on fragments with only more fragments set.
* `-G` shows the addresses the record route option holds. hping3 shows 1.2.3.4 as the first one.
* With `-k`, each reply is matched to the last packet sent to the port it came from. hping3 matches them all to the first packet and marks them `DUP!`.
* Scan mode prints its table to the end; hping3 3.0.0-alpha-2 on Debian aborts with "buffer overflow detected" after the table header.
* `-E` without `-d` sends the whole file (up to the largest packet); `-r` shows the plain change of the id.
* `-v` prints `hping-rs version 0.1.0`.
* `--json` is new, and so are the scan states in it.

## Documentation

* `hping-rs --help` and `man hping-rs` list every option.
* The [docs site](https://rangertaha.github.io/hping-rs/) has the install notes, usage, firewall examples, the comparison with hping3 and how the tests work.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The tests send packets only on a test network made of network namespaces (`unshare -rnm`), so `make test` needs no root and never sends a packet on a real interface. They skip themselves where unprivileged user namespaces aren't allowed.

## TODO

* IPv6
* ICMP error messages with a custom quoted IP header (`--icmp-ipver` and the rest)
* Test on real hardware and busy networks (so far only veth pairs in network namespaces)
* hping3's packet loss compensation for `-r`

## License

MIT, see [LICENSE](LICENSE).
