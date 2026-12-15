# Compared with hping3

hping-rs takes hping3's options with the same letters and long names and prints the same lines, so scripts that read hping3's output work with it.

`scripts/compare.sh` (or `make compare`) runs hping3 3.0.0-alpha-2 and hping-rs with the same arguments on the test network, inside a throwaway network namespace where hping3 runs as root without sudo, and compares stdout, stderr and exit codes. Round trip times, IP ids, random source ports, timestamps, TCP sequence numbers and the hex dumps that hold them are masked. hping3's name lookup progress ("get hostname..." and backspaces) and its memlockall warnings are dropped. Last run: 59 of 70 cases the same (84%), 11 known differences (listed below) and none unexpected. The full list of cases is [below](#all-cases).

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

## All cases

The last run of `scripts/compare.sh` against hping3 3.0.0-alpha-2 (59 same, 11 known differences, 0 unexpected differences), with nftables rules in the namespace. `data.txt` is a file the script writes first.

| Result | Arguments (both tools) |
|---|---|
| same | `-S -p 80 -c 2 -i u100000 192.0.2.10` |
| same | `-S -p 81 -c 1 192.0.2.10` |
| same | `-S -p 82 -c 1 192.0.2.10` |
| same | `-S -p 83 -c 1 192.0.2.10` |
| same | `-S -p 84 -c 1 192.0.2.10` |
| same | `-n -S -p 85 -c 1 192.0.2.10` |
| same | `-n -S -p 86 -c 1 192.0.2.10` |
| same | `-c 1 192.0.2.10` |
| same | `-n -SA -p 80 -c 1 192.0.2.10` |
| same | `-n -S -R -c 1 192.0.2.10` |
| same | `-n -F -S -U -c 1 192.0.2.10` |
| same | `-n -F -P -U -X -Y -R -A -p 80 -c 1 192.0.2.10` |
| differs (known) | `-n -V -S -p 80 -c 1 192.0.2.10` |
| same | `-n -V -S -p 83 -c 1 192.0.2.10` |
| same | `-n -q -S -p 80 -c 2 -i u100000 192.0.2.10` |
| same | `-n -Q -S -p 80 -c 3 -i u100000 192.0.2.10` |
| same | `-n -S -p 80 -c 2 --tcp-timestamp 192.0.2.10` |
| same | `-n -S -p ++79 -c 3 -s 5000 -i u100000 192.0.2.10` |
| differs (known) | `-n -S -p +80 -c 3 -s 5000 -k 192.0.2.10` |
| same | `-n -S -p 80 -c 1 --tcpexitcode 192.0.2.10` |
| same | `-n -S -p 81 -c 1 --tcpexitcode 192.0.2.10` |
| same | `-n -S -p 80 -c 1 -t 5 -N 1234 -w 1000 -M 100 -L 5 -o 10 --tcp-mss 1000 192.0.2.10` |
| same | `-n -S -p 80 -c 1 -O 7 192.0.2.10` |
| same | `-n -S -p 80 -c 1 -b 192.0.2.10` |
| same | `-n -S -p 80 -c 1 -a 192.0.2.2 192.0.2.10` |
| same | `-n -S -p 80 -c 1 -I probe0 192.0.2.10` |
| same | `-n -S -p 80 -c 1 h10.test` |
| same | `-2 -p 53 -c 1 192.0.2.10` |
| same | `-n -2 -p 53 -c 1 -s 3000 192.0.2.10` |
| same | `-n -2 -p 54 -c 1 192.0.2.10` |
| same | `-n -2 -p 55 -c 1 192.0.2.10` |
| same | `-n -2 -p 7 -c 2 -d 4 -i u100000 192.0.2.10` |
| same | `-n -V -2 -p 7 -c 1 192.0.2.10` |
| same | `-n -2 -c 1 -e abc -p 53 192.0.2.10` |
| same | `-n -2 -c 1 -p 53 -j 192.0.2.10` |
| same | `-1 -c 2 -i u100000 192.0.2.10` |
| same | `-n -V -1 -c 1 192.0.2.10` |
| same | `-n -1 --icmp-ts -c 1 192.0.2.10` |
| same | `-n -1 -C 13 -V -c 1 192.0.2.10` |
| same | `-n --icmp-addr -c 1 192.0.2.10` |
| same | `-n -1 -c 1 -C 3 192.0.2.10` |
| same | `-n -1 -c 1 -C 5 -K 1 192.0.2.10` |
| same | `-n -1 -c 3 -r -i u100000 192.0.2.10` |
| same | `-n -1 -c 1 -W 192.0.2.10` |
| differs (known) | `-n -1 -c 1 -G 192.0.2.10` |
| same | `-n -1 -c 1 -d 20 -e SIGN -j -J 192.0.2.10` |
| same | `-n -1 -c 1 -E data.txt -d 16 192.0.2.10` |
| differs (known) | `-n -1 -c 3 -i u1000 192.0.2.10` |
| same | `-n -0 -H 253 -c 1 192.0.2.10` |
| same | `-n -0 -H 47 -c 1 192.0.2.10` |
| same | `-n -0 -H 6 -c 1 -d 20 192.0.2.10` |
| same | `-n -1 -c 2 -y -d 1200 -i u100000 203.0.113.10` |
| same | `-n -1 -c 1 -y -d 900 203.0.113.10` |
| differs (known) | `-n -1 -c 1 -d 1600 192.0.2.10` |
| same | `-n -1 -c 1 -f -d 100 192.0.2.10` |
| same | `-n -1 -c 1 -m 64 -d 100 192.0.2.10` |
| same | `-n -1 -c 1 -x 192.0.2.10` |
| same | `-T -S -p 80 -c 4 -i u200000 203.0.113.10` |
| same | `-T -n -S -p 80 -c 4 -i u200000 --tr-stop 203.0.113.10` |
| same | `-T -n -S -p 80 -c 3 -i u200000 --tr-no-rtt 203.0.113.10` |
| same | `-T -n -1 -c 3 -t 2 -i u200000 --tr-keep-ttl 203.0.113.10` |
| same | `-n -1 -c 1 -t 1 203.0.113.10` |
| same | `-n -0 -H 17 -c 1 -t 1 203.0.113.10` |
| differs (known) | `-8 79-86 -S 192.0.2.10` |
| differs (known) | `-8 79-86 -S -V 192.0.2.10` |
| differs (known) | `-n -S -p 80 -c 1 -I nosuch0 192.0.2.10` |
| same | `-n -S -p 80 -c 1 nosuch.invalid` |
| differs (known) | `-n -S -p 80 -c 1 --bogus 192.0.2.10` |
| differs (known) | `-n -S -p 80 -c 1` |
| differs (known) | `-v` |
