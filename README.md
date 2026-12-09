# iptableslint

[![tests](https://github.com/subnetsmith/iptableslint/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/iptableslint/actions/workflows/ci.yml)

Reads the output of `iptables-save` and lists firewall rules that leave a Linux box more open than you think, including Docker ports that skip UFW.

```
$ iptableslint examples/docker-host.rules
HIGH    line 13   Docker publishes tcp port 6379 (Redis) to 172.17.0.3:6379 and DOCKER-USER is empty: this skips your INPUT/UFW rules; bind it to 127.0.0.1 or filter it in DOCKER-USER
MEDIUM  line 12   Docker publishes tcp port 8080 to 172.17.0.2:80 and DOCKER-USER is empty: this skips your INPUT/UFW rules; bind it to 127.0.0.1 or filter it in DOCKER-USER
LOW     line 24   INPUT accepts port 22 (SSH) from any address; limit it with -s to your LAN or VPN
3 finding(s): 1 high, 1 medium, 1 low
```

## Install

```
cargo install --git https://github.com/subnetsmith/iptableslint
```

No Rust? Download a ready-to-run program for Linux, Windows or macOS from [Releases](https://github.com/subnetsmith/iptableslint/releases/latest).

## Use

Check the live firewall (works the same for `ip6tables-save`):

```
sudo iptables-save | iptableslint -
```

Check a saved file. This one has no DROP policy, an open Docker API and a dead rule:

```
$ iptableslint examples/open-box.rules
HIGH    -         INPUT lets in anything not blocked (no DROP policy or catch-all DROP); set the policy to DROP and allow only what you need
HIGH    line 5    INPUT accepts port 2375 (Docker API without TLS) from any address; limit it with -s to your LAN or VPN
MEDIUM  -         FORWARD lets anything through (policy ACCEPT); if this box routes (Docker, VPN, a second network card) set it to DROP
MEDIUM  line 6    INPUT accepts port 5900 (VNC) from any address; limit it with -s to your LAN or VPN
LOW     line 8    1 rule(s) in INPUT after line 7 can never run: that rule matches every packet
5 finding(s): 2 high, 2 medium, 1 low
```

Show only the worst problems:

```
$ iptableslint --min high examples/open-box.rules
HIGH    -         INPUT lets in anything not blocked (no DROP policy or catch-all DROP); set the policy to DROP and allow only what you need
HIGH    line 5    INPUT accepts port 2375 (Docker API without TLS) from any address; limit it with -s to your LAN or VPN
2 finding(s): 2 high, 0 medium, 0 low
```

A clean ruleset:

```
$ iptableslint examples/good.rules
0 finding(s): 0 high, 0 medium, 0 low
```

Exit code is 0 when nothing is found, 1 when something is, 2 on an error, so it fits in a script or CI job.

## Why it's useful

Docker writes its own iptables rules, and published ports go through FORWARD, not INPUT. So `ufw deny 6379` does nothing for a container on `-p 6379:6379`. Many people find this out when their Redis or database is already public. This tool spots it, along with the usual firewall slips, in a second and without root (it reads text).

## How it works

- Parses `iptables-save` text: `*table` blocks, `:CHAIN POLICY` lines and `-A CHAIN ...` rules, keeping quoted comments whole and skipping `-c` counters.
- Works out what happens to a packet no rule matched: the chain policy, unless an earlier rule with no conditions (`-A INPUT -j DROP`) catches everything first. Rules after such a catch-all can never run, so they are reported and then ignored.
- With a default drop it checks for the two rules people forget: accept `ESTABLISHED,RELATED` replies and accept loopback (`-i lo`).
- Looks at ACCEPT rules in INPUT and in chains named like `*input*` (UFW's `ufw-user-input`) for admin and database ports with no `-s`, ipset or MAC limit. Loopback and VPN interfaces (`wg*`, `tun*`, `tailscale*`, `zt*`) count as limited.
- For Docker, reads the `DNAT` rules in the nat table's `DOCKER` chain (one per published port). If the filter table's `DOCKER-USER` chain does nothing but `RETURN`, each port not bound to 127.0.0.1 is reported.

## Limits

- It reads a saved ruleset, not the kernel. Run it again after changes.
- It does not read nftables-native rules (`nft list ruleset`). On nftables systems with the `iptables-nft` layer, `iptables-save` still works.
- It cannot tell which interface faces the internet, so a rule like `-i eth1 --dport 3306` still counts as open.
- `! --dport` rules and named ports (`--dport ssh`) are not checked for risky ports.
- If `DOCKER-USER` has any rule, it assumes you filter there and stays quiet; it does not check that the rules cover every port.

Only use on systems you own or have permission to check.

## License

MIT
