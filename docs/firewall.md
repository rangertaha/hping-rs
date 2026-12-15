# Firewall testing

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
