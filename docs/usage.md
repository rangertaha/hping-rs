# Usage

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
