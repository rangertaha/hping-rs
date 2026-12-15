# Security

## Reporting a vulnerability

Please don't open a public issue. Use GitHub private vulnerability reporting:
go to the Security tab of this repository and click "Report a vulnerability",
or open https://github.com/rangertaha/hping-rs/security/advisories/new.

Include the version (`hping-rs --version`), how it was installed, and the
steps to reproduce. I'll reply as soon as I can and credit you in the release
notes unless you'd rather not be named.

## Supported versions

Only the latest release gets fixes.

## Scope

hping-rs opens a raw IP socket and a packet socket, and the packages give it
CAP_NET_RAW, so any user on the machine can send crafted packets with it.
Bugs that let it send packets the user didn't ask for, send faster than one
packet every 10 ms, send from an address that isn't on a local interface,
read memory it shouldn't, parse received packets unsafely, or keep
privileges after the sockets are open are in scope.

## Use

hping-rs is for testing your own firewalls, path MTU and network paths: only
send packets to networks and hosts you own or are allowed to test. Probing
other people's networks can break their rules or the law.

Some of hping3's features are left out on purpose: `--flood`,
`--rand-source`, `--rand-dest`, and `-a` with an address that isn't on one of
your interfaces. Packets go out at most every 10 ms (`-i u10000`), and a run
stops after 5 packets unless `-c` says otherwise. `-b` (a wrong TCP, UDP or
ICMP checksum) is kept for checking how your own stack and firewall handle
bad packets.

If you don't want every user on a machine to be able to send crafted
packets, don't install the package there, or remove the capability with
`sudo setcap -r /usr/bin/hping-rs`.
