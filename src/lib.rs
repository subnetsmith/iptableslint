//! iptableslint: read the output of `iptables-save` (or `ip6tables-save`) and
//! flag firewall rules that leave a Linux box more open than its owner thinks.
//!
//! We read the saved text, not the live kernel tables, so the tool needs no
//! root and can check a file copied from another machine.

use std::fmt;
use std::io::Read;

/// Biggest input we will read. A home server's ruleset is a few KB, even with
/// Docker and UFW; the cap stops a wrong path (a huge log) from eating memory.
pub const MAX_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Severity> {
        match s.to_ascii_lowercase().as_str() {
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // pad (not write_str) so "{:<7}" column widths work.
        f.pad(match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
        })
    }
}

#[derive(Debug, PartialEq)]
pub struct Finding {
    pub severity: Severity,
    /// None when the problem is something missing (a policy or rule).
    pub line: Option<usize>,
    pub message: String,
}

/// A chain's default action, from a `:INPUT DROP [0:0]` line.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    pub line: usize,
    pub table: String,
    pub chain: String,
    /// "ACCEPT", "DROP", or "-" for user-made chains (they have no policy).
    pub policy: String,
}

/// One `-A CHAIN ...` line.
#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub line: usize,
    pub table: String,
    pub chain: String,
    /// Everything after `-A CHAIN`, split like a shell would.
    pub args: Vec<String>,
}

/// Options that narrow which packets a rule matches. A rule with none of
/// them matches every packet, so nothing after it in the chain can run.
const MATCH_OPTS: &[&str] = &["-s", "-d", "-i", "-o", "-p", "-m", "-f"];

impl Rule {
    /// The value after the first of `names`, and whether a `!` came before it.
    pub fn opt(&self, names: &[&str]) -> Option<(bool, &str)> {
        let i = self.args.iter().position(|a| names.contains(&a.as_str()))?;
        let negated = i > 0 && self.args[i - 1] == "!";
        self.args.get(i + 1).map(|v| (negated, v.as_str()))
    }

    pub fn target(&self) -> Option<&str> {
        self.opt(&["-j", "-g"]).map(|(_, v)| v)
    }

    pub fn is_unconditional(&self) -> bool {
        // `-m comment` only labels a rule; it does not narrow what it matches.
        !self.args.iter().enumerate().any(|(i, a)| {
            MATCH_OPTS.contains(&a.as_str()) && !(a == "-m" && self.args.get(i + 1).is_some_and(|m| m == "comment"))
        })
    }

    /// "tcp", "udp" or "all" when the rule matches new connections to every port
    /// from anywhere, like `-p tcp -j ACCEPT`. Any option we do not know may
    /// narrow the rule (an interface, an address, a time), so then it is None.
    fn every_port(&self) -> Option<&str> {
        let known = ["-p", "-m", "--comment", "--state", "--ctstate", "-j"];
        if self.is_unconditional() || self.args.iter().any(|a| a == "!" || (a.starts_with('-') && !known.contains(&a.as_str()))) {
            return None;
        }
        let modules = ["comment", "tcp", "udp", "state", "conntrack"];
        let plain = self.args.windows(2).all(|w| w[0] != "-m" || modules.contains(&w[1].as_str()));
        let new = self.opt(&["--state", "--ctstate"]).map_or(true, |(_, s)| s.contains("NEW"));
        let proto = self.opt(&["-p"]).map_or("all", |(_, p)| p);
        (plain && new && ["tcp", "udp", "all"].contains(&proto)).then_some(proto)
    }

    fn is_terminal(&self) -> bool {
        matches!(self.target(), Some("ACCEPT" | "DROP" | "REJECT"))
    }

    /// Destination ports as (low, high) ranges; None means "any port".
    /// A negated port (`! --dport 22`) also counts as "any": it matches almost everything.
    fn dports(&self) -> Option<Vec<(u16, u16)>> {
        let (neg, spec) = self.opt(&["--dport", "--dports", "--destination-port"])?;
        if neg {
            return None;
        }
        let mut out = Vec::new();
        for part in spec.split(',') {
            let (lo, hi) = part.split_once(':').unwrap_or((part, part));
            // An unparsable port is left out rather than guessed at.
            if let (Ok(lo), Ok(hi)) = (lo.parse(), hi.parse()) {
                out.push((lo, hi));
            }
        }
        Some(out)
    }

    /// True when anyone on any network can match this rule.
    fn open_to_anyone(&self) -> bool {
        // `! -s 10.0.0.0/8` means "everyone except the LAN", so still open.
        let source_any = match self.opt(&["-s"]) {
            None | Some((true, _)) => true,
            Some((false, s)) => s == "0.0.0.0/0" || s == "::/0",
        };
        // These all limit who can match: an address range, an ipset, a MAC.
        let limited = ["--src-range", "--match-set", "--mac-source"]
            .iter()
            .any(|o| self.args.iter().any(|a| a == o));
        // shortcut: we cannot know which interface faces the internet, so only
        // loopback and common VPN names count as private. Upgrade with a --wan flag if needed.
        let private_if = match self.opt(&["-i"]) {
            Some((false, i)) => ["lo", "wg", "tun", "tailscale", "zt"].iter().any(|p| i.starts_with(p)),
            _ => false,
        };
        source_any && !limited && !private_if
    }
}

#[derive(Debug, Default)]
pub struct Ruleset {
    pub policies: Vec<Policy>,
    pub rules: Vec<Rule>,
}

/// Split a line into words, keeping "quoted strings" (rule comments) whole.
fn split_args(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut have_word = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quote => cur.extend(chars.next()),
            '"' => {
                in_quote = !in_quote;
                have_word = true;
            }
            c if c.is_whitespace() && !in_quote => {
                if have_word {
                    out.push(std::mem::take(&mut cur));
                    have_word = false;
                }
            }
            c => {
                cur.push(c);
                have_word = true;
            }
        }
    }
    if in_quote {
        return Err("unclosed quote".into());
    }
    if have_word {
        out.push(cur);
    }
    Ok(out)
}

/// Parse iptables-save text. Errors name the line, so a wrong file is obvious.
pub fn parse(text: &str) -> Result<Ruleset, String> {
    let mut set = Ruleset::default();
    let mut table: Option<String> = None;
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = |why: &str| format!("line {n}: {why}; is this the output of iptables-save?");
        if let Some(name) = line.strip_prefix('*') {
            table = Some(name.to_string());
        } else if line == "COMMIT" {
            table = None;
        } else if let Some(rest) = line.strip_prefix(':') {
            let t = table.clone().ok_or_else(|| bad("chain outside a *table block"))?;
            let mut parts = rest.split_whitespace();
            let (Some(chain), Some(policy)) = (parts.next(), parts.next()) else {
                return Err(bad("chain line needs a name and a policy"));
            };
            set.policies.push(Policy { line: n, table: t, chain: chain.into(), policy: policy.into() });
        } else {
            let t = table.clone().ok_or_else(|| bad("rule outside a *table block"))?;
            let mut args = split_args(line).map_err(|e| bad(&e))?;
            // `iptables-save -c` puts packet counters like [12:3456] first.
            if args.first().is_some_and(|a| a.starts_with('[')) {
                args.remove(0);
            }
            if args.len() < 2 || args[0] != "-A" {
                return Err(bad("expected '-A CHAIN ...'"));
            }
            let chain = args[1].clone();
            set.rules.push(Rule { line: n, table: t, chain, args: args.split_off(2) });
        }
    }
    if set.policies.is_empty() && set.rules.is_empty() {
        return Err("no tables found; pipe in the output of `sudo iptables-save`".into());
    }
    Ok(set)
}

/// Ports that should almost never be open to the whole internet.
/// High = commonly has no password by default or is a favourite of worms.
const RISKY_PORTS: &[(u16, &str, Severity)] = &[
    (22, "SSH", Severity::Low),
    (23, "Telnet", Severity::High),
    (111, "rpcbind", Severity::Medium),
    (139, "NetBIOS", Severity::High),
    (445, "SMB", Severity::High),
    (1883, "MQTT", Severity::Medium),
    (2049, "NFS", Severity::Medium),
    (2375, "Docker API without TLS", Severity::High),
    (3306, "MySQL", Severity::Medium),
    (3389, "RDP", Severity::Medium),
    (5432, "PostgreSQL", Severity::Medium),
    (5900, "VNC", Severity::Medium),
    (6379, "Redis", Severity::High),
    (8006, "Proxmox web UI", Severity::Medium),
    (9200, "Elasticsearch", Severity::High),
    (11211, "memcached", Severity::High),
    (27017, "MongoDB", Severity::High),
];

fn risky_ports_in(ranges: &[(u16, u16)]) -> Vec<&'static (u16, &'static str, Severity)> {
    RISKY_PORTS
        .iter()
        .filter(|(p, _, _)| ranges.iter().any(|(lo, hi)| lo <= p && p <= hi))
        .collect()
}

/// Chains that handle traffic coming in to this host: INPUT itself plus
/// user chains like UFW's `ufw-user-input`.
fn is_input_chain(chain: &str) -> bool {
    chain == "INPUT" || (chain.to_ascii_lowercase().contains("input") && chain != "OUTPUT")
}

pub fn audit(set: &Ruleset) -> Vec<Finding> {
    let mut out = Vec::new();
    let filter: Vec<&Rule> = set.rules.iter().filter(|r| r.table == "filter").collect();

    // Rules after an unconditional ACCEPT/DROP/REJECT never run. Find them first,
    // because the other checks should ignore dead rules.
    let mut dead: Vec<usize> = Vec::new();
    // A chain is named by table AND name: nat and filter can both have INPUT.
    let mut chains: Vec<(&str, &str)> = Vec::new();
    for r in &set.rules {
        if !chains.contains(&(&r.table, &r.chain)) {
            chains.push((&r.table, &r.chain));
        }
    }
    for (table, chain) in chains {
        let in_chain: Vec<&Rule> = set.rules.iter().filter(|r| r.table == table && r.chain == chain).collect();
        if let Some(stop) = in_chain.iter().position(|r| r.is_unconditional() && r.is_terminal()) {
            let after = &in_chain[stop + 1..];
            if let Some(first) = after.first() {
                out.push(Finding {
                    severity: Severity::Low,
                    line: Some(first.line),
                    message: format!(
                        "{} rule(s) in {chain} after line {} can never run: that rule matches every packet",
                        after.len(),
                        in_chain[stop].line
                    ),
                });
                dead.extend(after.iter().map(|r| r.line));
            }
        }
    }
    let live = |r: &&Rule| !dead.contains(&r.line);

    // What happens to a packet that no INPUT/FORWARD rule matched?
    let default_drops = |chain: &str| -> Option<bool> {
        let pol = set.policies.iter().find(|p| p.table == "filter" && p.chain == chain)?;
        let catch_all = filter.iter().find(|r| r.chain == chain && r.is_unconditional() && r.is_terminal());
        Some(match catch_all {
            Some(r) => r.target() != Some("ACCEPT"),
            None => pol.policy != "ACCEPT",
        })
    };
    let input_drops = default_drops("INPUT");
    if input_drops == Some(false) {
        out.push(Finding {
            severity: Severity::High,
            line: None,
            message: "INPUT lets in anything not blocked (no DROP policy or catch-all DROP); \
                      set the policy to DROP and allow only what you need"
                .into(),
        });
    }
    if default_drops("FORWARD") == Some(false) {
        out.push(Finding {
            severity: Severity::Medium,
            line: None,
            message: "FORWARD lets anything through (policy ACCEPT); if this box routes \
                      (Docker, VPN, a second network card) set it to DROP"
                .into(),
        });
    }

    let input_rules: Vec<&Rule> = filter.iter().copied().filter(live).filter(|r| is_input_chain(&r.chain)).collect();
    if input_drops == Some(true) {
        let allows_replies = input_rules.iter().any(|r| {
            r.target() == Some("ACCEPT")
                && r.opt(&["--ctstate", "--state"]).is_some_and(|(neg, s)| !neg && s.contains("ESTABLISHED"))
        });
        if !allows_replies {
            out.push(Finding {
                severity: Severity::Medium,
                line: None,
                message: "INPUT drops by default but never accepts ESTABLISHED,RELATED: replies to this \
                          host's own connections (updates, DNS) will be dropped"
                    .into(),
            });
        }
        let allows_lo = input_rules
            .iter()
            .any(|r| r.target() == Some("ACCEPT") && r.opt(&["-i"]) == Some((false, "lo")));
        if !allows_lo {
            out.push(Finding {
                severity: Severity::Low,
                line: None,
                message: "INPUT drops by default but has no '-i lo -j ACCEPT': local services talking \
                          to each other over 127.0.0.1 may break"
                    .into(),
            });
        }
    }

    // Admin and database ports accepted from anywhere.
    for r in &input_rules {
        if r.target() != Some("ACCEPT") || !r.open_to_anyone() {
            continue;
        }
        if let Some(proto) = r.every_port() {
            let what = if proto == "all" { "every port".to_string() } else { format!("every {proto} port") };
            out.push(Finding {
                severity: Severity::High,
                line: Some(r.line),
                message: format!("{} accepts {what} from any address; add --dport for the ports you need", r.chain),
            });
        }
        let Some(ports) = r.dports() else { continue };
        for (port, name, sev) in risky_ports_in(&ports) {
            out.push(Finding {
                severity: *sev,
                line: Some(r.line),
                message: format!("{} accepts port {port} ({name}) from any address; limit it with -s to your LAN or VPN", r.chain),
            });
        }
    }

    out.extend(docker_bypass(set, &filter));
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.line.cmp(&b.line)));
    out
}

/// Docker publishes container ports with DNAT in the nat table. Those packets
/// go through FORWARD, not INPUT, so UFW and INPUT rules never see them. The
/// only place Docker leaves for your own filtering is the DOCKER-USER chain.
fn docker_bypass(set: &Ruleset, filter: &[&Rule]) -> Vec<Finding> {
    let user_filters = filter
        .iter()
        .any(|r| r.chain == "DOCKER-USER" && !(r.is_unconditional() && r.target() == Some("RETURN")));
    if user_filters {
        // There is some filtering; we cannot tell if it covers every port, so stay quiet.
        return Vec::new();
    }
    let mut out = Vec::new();
    for r in set.rules.iter().filter(|r| r.table == "nat" && r.chain == "DOCKER" && r.target() == Some("DNAT")) {
        // A port published as 127.0.0.1:5432:5432 only listens on loopback.
        if let Some((false, d)) = r.opt(&["-d"]) {
            if d.starts_with("127.") || d == "::1/128" {
                continue;
            }
        }
        let Some(ports) = r.dports() else { continue };
        let proto = r.opt(&["-p"]).map_or("all", |(_, p)| p);
        let to = r.opt(&["--to-destination"]).map_or("?", |(_, t)| t);
        let risky = risky_ports_in(&ports);
        let sev = if risky.iter().any(|(_, _, s)| *s >= Severity::Medium) { Severity::High } else { Severity::Medium };
        let spec = ports.iter().map(|(lo, hi)| if lo == hi { lo.to_string() } else { format!("{lo}-{hi}") }).collect::<Vec<_>>().join(",");
        let name = risky.first().map_or(String::new(), |(_, n, _)| format!(" ({n})"));
        out.push(Finding {
            severity: sev,
            line: Some(r.line),
            message: format!(
                "Docker publishes {proto} port {spec}{name} to {to} and DOCKER-USER is empty: this skips your \
                 INPUT/UFW rules; bind it to 127.0.0.1 or filter it in DOCKER-USER"
            ),
        });
    }
    out
}

/// Read at most MAX_BYTES of UTF-8 text.
pub fn read_capped(reader: impl Read) -> Result<String, String> {
    let mut buf = Vec::new();
    reader
        .take(MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    if buf.len() as u64 > MAX_BYTES {
        return Err(format!("input is bigger than {MAX_BYTES} bytes; is this really iptables-save output?"));
    }
    String::from_utf8(buf).map_err(|_| "input is not UTF-8 text".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &str) -> Vec<Finding> {
        audit(&parse(text).unwrap())
    }

    fn has(f: &[Finding], sev: Severity, needle: &str) -> bool {
        f.iter().any(|x| x.severity == sev && x.message.contains(needle))
    }

    #[test]
    fn good_ruleset_has_no_findings() {
        assert_eq!(run(include_str!("../examples/good.rules")), vec![]);
    }

    #[test]
    fn docker_ports_that_skip_ufw_are_found() {
        let f = run(include_str!("../examples/docker-host.rules"));
        assert!(has(&f, Severity::Medium, "port 8080 to 172.17.0.2:80"));
        assert!(has(&f, Severity::High, "port 6379 (Redis)"));
        // Bound to 127.0.0.1: not reachable from outside.
        assert!(!f.iter().any(|x| x.message.contains("5432")));
        // MySQL is limited to the LAN with -s; SSH from anywhere is only low.
        assert!(!f.iter().any(|x| x.message.contains("3306")));
        assert!(has(&f, Severity::Low, "port 22 (SSH)"));
        assert_eq!(f.len(), 3, "{f:#?}");
    }

    #[test]
    fn docker_user_rules_silence_the_bypass_warning() {
        let text = include_str!("../examples/docker-host.rules").replace(
            "-A DOCKER-USER -j RETURN",
            "-A DOCKER-USER ! -s 192.168.1.0/24 -j DROP\n-A DOCKER-USER -j RETURN",
        );
        assert!(!run(&text).iter().any(|x| x.message.contains("Docker publishes")));
    }

    #[test]
    fn open_box_findings() {
        let f = run(include_str!("../examples/open-box.rules"));
        assert!(has(&f, Severity::High, "INPUT lets in anything"));
        assert!(has(&f, Severity::Medium, "FORWARD lets anything through"));
        assert!(has(&f, Severity::High, "port 2375 (Docker API without TLS)"));
        assert!(has(&f, Severity::Medium, "port 5900 (VNC)"));
        assert!(has(&f, Severity::Low, "1 rule(s) in INPUT after line 7 can never run"));
        // The dead telnet DROP must not be judged.
        assert!(!f.iter().any(|x| x.message.contains("Telnet")));
    }

    #[test]
    fn drop_policy_without_replies_or_loopback() {
        let f = run("*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport 443 -j ACCEPT\nCOMMIT\n");
        assert!(has(&f, Severity::Medium, "ESTABLISHED"));
        assert!(has(&f, Severity::Low, "-i lo"));
    }

    #[test]
    fn catch_all_drop_counts_like_a_drop_policy() {
        let f = run("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -m state --state ESTABLISHED -j ACCEPT\n-A INPUT -j REJECT\nCOMMIT\n");
        assert_eq!(f, vec![]);
    }

    #[test]
    fn comment_on_the_catch_all_drop_does_not_hide_it() {
        let f = run("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -m state --state ESTABLISHED -j ACCEPT\n-A INPUT -m comment --comment \"drop the rest\" -j DROP\nCOMMIT\n");
        assert_eq!(f, vec![]);
    }

    #[test]
    fn accepting_every_port_is_found() {
        let with = |rule: &str| {
            run(&format!("*filter\n:INPUT DROP [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A INPUT {rule} -j ACCEPT\nCOMMIT\n"))
        };
        assert!(has(&with("-p tcp"), Severity::High, "every tcp port"));
        assert!(has(&with("-p udp -m comment --comment \"games\""), Severity::High, "every udp port"));
        assert!(has(&with("-m conntrack --ctstate NEW"), Severity::High, "accepts every port"));
        // Each of these is narrower than "everything from anyone".
        for ok in ["-s 192.168.1.0/24 -p tcp", "-i eth1 -p tcp", "-p icmp", "-p tcp -m tcp --dport 443", "-d 224.0.0.251/32 -p udp"] {
            assert_eq!(with(ok), vec![], "{ok}");
        }
    }

    #[test]
    fn negated_source_is_still_open_and_vpn_interface_is_not() {
        let f = run("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT ! -s 10.0.0.0/8 -p tcp --dport 6379 -j ACCEPT\n-A INPUT -i tailscale0 -p tcp --dport 27017 -j ACCEPT\n-A INPUT -j DROP\nCOMMIT\n");
        assert!(has(&f, Severity::High, "6379"));
        assert!(!f.iter().any(|x| x.message.contains("27017")));
    }

    #[test]
    fn same_chain_name_in_two_tables_is_kept_apart() {
        // nat INPUT ends with an ACCEPT; that must not make filter INPUT rules "dead".
        let text = "*nat\n:INPUT ACCEPT [0:0]\n-A INPUT -j ACCEPT\nCOMMIT\n*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 445 -j ACCEPT\n-A INPUT -j DROP\nCOMMIT\n";
        let f = run(text);
        assert!(has(&f, Severity::High, "445 (SMB)"));
    }

    #[test]
    fn counters_and_quotes_parse() {
        let set = parse("*filter\n:INPUT DROP [5:300]\n[3:180] -A INPUT -m comment --comment \"a \\\"b\\\" c\" -j ACCEPT\nCOMMIT\n").unwrap();
        assert_eq!(set.rules[0].args, ["-m", "comment", "--comment", "a \"b\" c", "-j", "ACCEPT"]);
    }

    #[test]
    fn bad_input_is_rejected_with_a_line_number() {
        assert!(parse("").unwrap_err().contains("no tables"));
        assert!(parse("PermitRootLogin yes\n").unwrap_err().contains("line 1"));
        assert!(parse("-A INPUT -j ACCEPT\n").unwrap_err().contains("outside a *table"));
        assert!(parse("*filter\n-A INPUT -m comment --comment \"oops\n").unwrap_err().contains("unclosed quote"));
        assert!(parse("*filter\n:INPUT\n").unwrap_err().contains("line 2"));
    }

    #[test]
    fn weird_ports_do_not_crash() {
        let f = run("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport ssh -j ACCEPT\n-A INPUT -p tcp ! --dport 22 -j ACCEPT\n-A INPUT -j DROP\nCOMMIT\n");
        assert!(!f.iter().any(|x| x.message.contains("port")), "{f:#?}");
    }

    #[test]
    fn read_capped_rejects_big_and_binary_input() {
        let big = vec![b'#'; MAX_BYTES as usize + 1];
        assert!(read_capped(&big[..]).unwrap_err().contains("bigger"));
        assert!(read_capped(&[0xff, 0xfe, 0x00][..]).unwrap_err().contains("UTF-8"));
    }
}
