// SPDX-License-Identifier: AGPL-3.0-or-later
#![allow(dead_code)]

//! UFW rule parsing, safe rule deletion and IP ban guards.
//!
//! Every guard here exists to stop a single keystroke from locking the
//! operator out: the SSH allow rule, loopback addresses and the address of the
//! currently connected SSH client are all refused.

use crate::audit;
use crate::sys::cmd::have;
use crate::sys::{valid_ip, Ctx};
use anyhow::{anyhow, Result};
use std::collections::BTreeSet;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleKind {
    Ufw,
    FirewalldPort(String),
    FirewalldService(String),
    FirewalldRich(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub num: u32,
    pub to: String,
    pub action: String,
    pub from: String,
    pub kind: RuleKind,
}

impl Rule {
    /// The first port named by the rule, e.g. `22` from `22/tcp`.
    pub fn port(&self) -> Option<u16> {
        let first = self
            .to
            .split_whitespace()
            .next()
            .unwrap_or("")
            .split('/')
            .next()
            .unwrap_or("");
        first.split(',').next().and_then(|p| p.trim().parse().ok())
    }

    pub fn proto(&self) -> &str {
        self.to
            .split_once('/')
            .map(|(_, p)| p.trim())
            .unwrap_or("any")
    }

    pub fn allows(&self) -> bool {
        self.action.to_ascii_uppercase().contains("ALLOW")
    }
}

/// A curated firewall service: the firewalld service name plus the ports UFW
/// should allow for the same service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirewallService {
    pub name: &'static str,
    pub label: &'static str,
    pub ports_desc: &'static str,
    pub ufw_ports: &'static [&'static str],
}

pub const SERVICES: &[FirewallService] = &[
    FirewallService {
        name: "http",
        label: "HTTP web server",
        ports_desc: "80/tcp",
        ufw_ports: &["80/tcp"],
    },
    FirewallService {
        name: "https",
        label: "HTTPS web server",
        ports_desc: "443/tcp",
        ufw_ports: &["443/tcp"],
    },
    FirewallService {
        name: "ssh",
        label: "SSH remote shell",
        ports_desc: "22/tcp",
        ufw_ports: &["22/tcp"],
    },
    FirewallService {
        name: "dns",
        label: "DNS resolver",
        ports_desc: "53/tcp, 53/udp",
        ufw_ports: &["53/tcp", "53/udp"],
    },
    FirewallService {
        name: "smtp",
        label: "SMTP mail server",
        ports_desc: "25/tcp",
        ufw_ports: &["25/tcp"],
    },
    FirewallService {
        name: "smtps",
        label: "SMTPS mail (TLS)",
        ports_desc: "465/tcp",
        ufw_ports: &["465/tcp"],
    },
    FirewallService {
        name: "submission",
        label: "Mail submission",
        ports_desc: "587/tcp",
        ufw_ports: &["587/tcp"],
    },
    FirewallService {
        name: "imap",
        label: "IMAP mail",
        ports_desc: "143/tcp",
        ufw_ports: &["143/tcp"],
    },
    FirewallService {
        name: "imaps",
        label: "IMAPS mail (TLS)",
        ports_desc: "993/tcp",
        ufw_ports: &["993/tcp"],
    },
    FirewallService {
        name: "mysql",
        label: "MySQL/MariaDB database",
        ports_desc: "3306/tcp",
        ufw_ports: &["3306/tcp"],
    },
    FirewallService {
        name: "postgresql",
        label: "PostgreSQL database",
        ports_desc: "5432/tcp",
        ufw_ports: &["5432/tcp"],
    },
    FirewallService {
        name: "redis",
        label: "Redis server",
        ports_desc: "6379/tcp",
        ufw_ports: &["6379/tcp"],
    },
    FirewallService {
        name: "wireguard",
        label: "WireGuard VPN",
        ports_desc: "51820/udp",
        ufw_ports: &["51820/udp"],
    },
    FirewallService {
        name: "cockpit",
        label: "Cockpit web console",
        ports_desc: "9090/tcp",
        ufw_ports: &["9090/tcp"],
    },
    FirewallService {
        name: "ntp",
        label: "NTP time sync",
        ports_desc: "123/udp",
        ufw_ports: &["123/udp"],
    },
    FirewallService {
        name: "ftp",
        label: "FTP file transfer",
        ports_desc: "21/tcp",
        ufw_ports: &["21/tcp"],
    },
    FirewallService {
        name: "rsyncd",
        label: "rsync daemon",
        ports_desc: "873/tcp",
        ufw_ports: &["873/tcp"],
    },
];

pub fn lookup_service(name: &str) -> Option<&'static FirewallService> {
    let name = name.trim();
    SERVICES
        .iter()
        .find(|svc| svc.name.eq_ignore_ascii_case(name))
}

/// Firewalld/UFW service names are alphanumeric plus `-`, `_` and `.`, starting
/// with an alphanumeric character and containing at least one letter so bare
/// ports and inverted ranges (`99999`, `0`, `9000-8000`) are never treated as
/// service names.
pub fn is_valid_service_name(name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() || name.len() > 64 {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && name.chars().any(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn ufw_rule_matches_port_spec(rule: &Rule, spec: &str) -> bool {
    let (port_part, proto) = match spec.split_once('/') {
        Some((p, proto)) => (p.trim(), proto.trim()),
        None => (spec.trim(), "tcp"),
    };
    let rule_proto = rule.proto().trim();
    if !rule_proto.eq_ignore_ascii_case("any") && !rule_proto.eq_ignore_ascii_case(proto) {
        return false;
    }
    let to = rule.to.trim();
    let to_ports = to.split_once('/').map(|(p, _)| p).unwrap_or(to);
    to_ports.split(',').map(str::trim).any(|entry| {
        if let Some((start, end)) = entry.split_once(':').or_else(|| entry.split_once('-')) {
            let start = start.trim().parse::<u32>().unwrap_or(u32::MAX);
            let end = end.trim().parse::<u32>().unwrap_or(0);
            let port = port_part.parse::<u32>().unwrap_or(0);
            port >= start && port <= end
        } else {
            entry == port_part
        }
    })
}

fn rule_service_name(rule: &Rule) -> Option<String> {
    if let RuleKind::FirewalldService(name) = &rule.kind {
        return Some(name.trim().to_ascii_lowercase());
    }
    let first = rule.to.split_whitespace().next()?;
    let first = first.strip_prefix("service:").unwrap_or(first);
    if first.is_empty()
        || first
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '/' | ',' | ':' | '-'))
    {
        return None;
    }
    Some(first.to_ascii_lowercase())
}

/// True when the rule represents the given service: a firewalld service rule
/// (`service:<name>` or `<name>`) or an allow rule covering any of the service's
/// UFW ports.
pub fn rule_matches_service(rule: &Rule, svc: &FirewallService) -> bool {
    if !rule.allows() {
        return false;
    }
    let from = rule.from.trim();
    if !(from.is_empty() || from.eq_ignore_ascii_case("anywhere")) {
        return false;
    }
    if let Some(name) = rule_service_name(rule) {
        if name.eq_ignore_ascii_case(svc.name) {
            return true;
        }
    }
    svc.ufw_ports
        .iter()
        .any(|spec| ufw_rule_matches_port_spec(rule, spec))
}

/// Curated services currently allowed by the given rules.
pub fn active_services(rules: &[Rule]) -> BTreeSet<String> {
    let mut active = BTreeSet::new();
    for svc in SERVICES {
        if rules.iter().any(|rule| rule_matches_service(rule, svc)) {
            active.insert(svc.name.to_string());
        }
    }
    active
}

fn is_verb(token: &str) -> bool {
    matches!(
        token.to_ascii_uppercase().as_str(),
        "ALLOW" | "DENY" | "REJECT" | "LIMIT"
    )
}

/// Parse `ufw status numbered` output.
pub fn parse_numbered(text: &str) -> Vec<Rule> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix('[') else {
            continue;
        };
        let Some((num, tail)) = rest.split_once(']') else {
            continue;
        };
        let Ok(num) = num.trim().parse::<u32>() else {
            continue;
        };
        let fields: Vec<&str> = tail.split_whitespace().collect();
        let Some(verb_at) = fields.iter().position(|f| is_verb(f)) else {
            continue;
        };
        let to = fields[..verb_at].join(" ");
        if to.is_empty() {
            continue;
        }
        let mut action = fields[verb_at].to_string();
        let mut from_at = verb_at + 1;
        if let Some(next) = fields.get(verb_at + 1) {
            if matches!(next.to_ascii_uppercase().as_str(), "IN" | "OUT" | "FWD") {
                action.push(' ');
                action.push_str(next);
                from_at = verb_at + 2;
            }
        }
        let from = fields[from_at.min(fields.len())..].join(" ");
        out.push(Rule {
            num,
            to,
            action,
            from,
            kind: RuleKind::Ufw,
        });
    }
    out
}

fn normalise_ip(text: &str) -> String {
    crate::sys::normalize_ip(text)
}

pub fn is_loopback(ip: &str) -> bool {
    let ip = normalise_ip(ip);
    ip == "::1" || ip == "localhost" || ip.starts_with("127.")
}

/// True for sources that mean "the whole internet", which must never be
/// deleted blindly.
pub fn is_blanket(from: &str) -> bool {
    let from = from.trim().to_ascii_lowercase();
    matches!(
        from.as_str(),
        "anywhere" | "anywhere (v6)" | "0.0.0.0/0" | "::/0" | "any" | ""
    )
}

/// True when a TCP port spec (single port, comma list or inclusive range)
/// covers `target_port`.
pub fn port_spec_covers_port(spec: &str, target_port: u16) -> bool {
    let first = spec.split_whitespace().next().unwrap_or("").trim();
    let (ports, proto) = first
        .split_once('/')
        .map(|(ports, proto)| (ports, proto.trim()))
        .unwrap_or((first, "any"));
    if !proto.eq_ignore_ascii_case("any") && !proto.eq_ignore_ascii_case("tcp") {
        return false;
    }
    ports.split(',').any(|entry| {
        let entry = entry.trim();
        if let Some((start, end)) = split_port_range(entry) {
            match (start.trim().parse::<u16>(), end.trim().parse::<u16>()) {
                (Ok(start), Ok(end)) => start <= end && start <= target_port && target_port <= end,
                _ => false,
            }
        } else {
            entry.parse::<u16>().ok() == Some(target_port)
        }
    })
}

/// True when deleting this rule would cut the active SSH access path.
pub fn is_ssh_rule(rule: &Rule, ssh_port: &str) -> bool {
    if !rule.allows() {
        return false;
    }
    let Ok(ssh_port_number) = ssh_port.trim().parse::<u16>() else {
        return false;
    };
    if port_spec_covers_port(&rule.to, ssh_port_number) {
        return true;
    }
    // firewalld's `ssh` service is port 22 unless overridden elsewhere.
    ssh_port_number == 22 && rule_service_name(rule).as_deref() == Some("ssh")
}

/// Guard a deletion. Specific non-SSH port rules may be deleted; the SSH allow
/// rule, loopback sources, the current SSH client and blanket-to-blanket rules
/// never may.
pub fn guard_delete(rule: &Rule, ssh_port: &str, client_ip: Option<&str>) -> Result<()> {
    if is_ssh_rule(rule, ssh_port) {
        return Err(anyhow!(
            "refusing to delete the SSH allow rule ({}) — you would lose remote access",
            rule.to
        ));
    }
    let from = normalise_ip(&rule.from);
    if is_loopback(&from) {
        return Err(anyhow!(
            "refusing to delete rule #{} for the loopback address {}",
            rule.num,
            from
        ));
    }
    if let Some(client) = client_ip {
        if from == normalise_ip(client) {
            return Err(anyhow!(
                "refusing to delete rule #{} for your own SSH client address {}",
                rule.num,
                from
            ));
        }
    }
    let to = rule.to.trim().to_ascii_lowercase();
    let to_blanket = matches!(to.as_str(), "anywhere" | "any" | "" | "0.0.0.0/0" | "::/0");
    if to_blanket && is_blanket(&rule.from) {
        return Err(anyhow!(
            "refusing to delete rule #{} because both its target and source are blanketed",
            rule.num
        ));
    }
    Ok(())
}

/// Guard adding a deny/ban rule for a remote address.
pub fn guard_ban(ip: &str, client_ip: Option<&str>) -> Result<()> {
    let ip = normalise_ip(ip);
    if !valid_ip(&ip) {
        return Err(anyhow!("'{}' is not a valid IP address", ip));
    }
    if is_loopback(&ip) {
        return Err(anyhow!("refusing to ban the loopback address {}", ip));
    }
    if let Some(client) = client_ip {
        if ip == normalise_ip(client) {
            return Err(anyhow!(
                "refusing to ban your own SSH client address {}",
                ip
            ));
        }
    }
    Ok(())
}

fn run(args: &[&str]) -> Result<String> {
    let out = Command::new("ufw")
        .args(args)
        .output()
        .map_err(|e| anyhow!("could not run ufw: {}", e))?;
    if !out.status.success() {
        return Err(anyhow!(
            "ufw failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// ufw accepts a single port, a comma list, or an inclusive range, with an
/// optional tcp/udp protocol.
fn split_port_range(part: &str) -> Option<(&str, &str)> {
    part.split_once(':').or_else(|| part.split_once('-'))
}

pub fn valid_rule_target(port: &str, proto: &str) -> bool {
    if !matches!(proto, "tcp" | "udp") {
        return false;
    }
    !port.trim().is_empty()
        && port.split(',').all(|part| {
            let part = part.trim();
            match split_port_range(part) {
                Some((start, end)) => {
                    crate::sys::valid_port(start)
                        && crate::sys::valid_port(end)
                        && start.parse::<u32>().unwrap_or(u32::MAX)
                            <= end.parse::<u32>().unwrap_or(0)
                }
                None => crate::sys::valid_port(part),
            }
        })
}

/// ufw wants `start:end`; accept the friendlier `start-end` too.
pub fn normalize_ufw_ports(port: &str) -> String {
    port.split(',')
        .map(|part| part.trim().replace('-', ":"))
        .collect::<Vec<_>>()
        .join(",")
}

/// firewalld wants `start-end` and one `--add-port` per comma entry.
pub fn firewalld_port_specs(port: &str, proto: &str) -> Vec<String> {
    port.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| format!("{}/{}", part.replace(':', "-"), proto))
        .collect()
}

/// Locate the exact rule again in a fresh `ufw status numbered` listing.
/// Rule numbers shift whenever a rule above them changes, so a stale number
/// must never be deleted blindly.
pub fn find_same_rule(fresh: &[Rule], stale: &Rule) -> Option<Rule> {
    fresh
        .iter()
        .find(|r| {
            r.num == stale.num
                && r.to == stale.to
                && r.action == stale.action
                && r.from == stale.from
        })
        .cloned()
}

/// Pick the active firewall backend first; when neither is active, fall back
/// to the platform preference and then to whichever frontend is installed.
pub fn select_backend(
    ufw_present: bool,
    ufw_active: bool,
    fw_present: bool,
    fw_active: bool,
    prefer_ufw: bool,
) -> &'static str {
    let ufw_active = ufw_present && ufw_active;
    let fw_active = fw_present && fw_active;
    if ufw_active && fw_active {
        return if prefer_ufw { "ufw" } else { "firewalld" };
    }
    if ufw_active {
        return "ufw";
    }
    if fw_active {
        return "firewalld";
    }
    if prefer_ufw {
        if ufw_present {
            "ufw"
        } else if fw_present {
            "firewalld"
        } else {
            "none"
        }
    } else if fw_present {
        "firewalld"
    } else if ufw_present {
        "ufw"
    } else {
        "none"
    }
}

fn ufw_active() -> bool {
    if cfg!(test) || !have("ufw") {
        return false;
    }
    Command::new("ufw")
        .arg("status")
        .stderr(std::process::Stdio::null())
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .map(|l| l.trim().starts_with("Status: active"))
                .unwrap_or(false)
        })
        .unwrap_or(false)
}

fn firewalld_active() -> bool {
    if cfg!(test) || !have("firewall-cmd") {
        return false;
    }
    Command::new("firewall-cmd")
        .arg("--state")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn prefer_ufw() -> bool {
    crate::sys::EnvInfo::detect().os_family == "debian"
}

/// Consolidated firewall state collected with the minimum number of
/// subprocess calls. UFW needs a single `ufw status numbered` and firewalld a
/// single `firewall-cmd --list-all` run.
#[derive(Debug, Clone, Default)]
pub struct FirewallSnapshot {
    pub backend: String,
    pub status: String,
    pub active: bool,
    pub rules: Vec<Rule>,
}

/// The backend currently in use, detected active-first.
pub fn backend() -> &'static str {
    match collect_snapshot().backend.as_str() {
        "ufw" => "ufw",
        "firewalld" => "firewalld",
        _ => "none",
    }
}

pub fn available() -> bool {
    backend() != "none"
}

pub fn backend_label() -> &'static str {
    backend()
}

fn firewall_cmd(args: &[&str]) -> Result<String> {
    let out = Command::new("firewall-cmd")
        .args(args)
        .output()
        .map_err(|e| anyhow!("could not run firewall-cmd: {}", e))?;
    if !out.status.success() {
        return Err(anyhow!(
            "firewall-cmd failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn quoted_attr(rule: &str, key: &str) -> Option<String> {
    let needle = format!("{}=\"", key);
    let start = rule.find(&needle)? + needle.len();
    let rest = &rule[start..];
    Some(rest.split('"').next().unwrap_or("").to_string())
}

pub fn parse_firewalld_rich(rule: &str, num: u32) -> Rule {
    let source = quoted_attr(rule, "source address").unwrap_or_default();
    let port = quoted_attr(rule, "port port").unwrap_or_default();
    let proto = quoted_attr(rule, "protocol").unwrap_or_else(|| "tcp".into());
    let lower = rule.to_ascii_lowercase();
    let action = if lower.contains("drop") {
        "DROP"
    } else if lower.contains("reject") {
        "REJECT"
    } else if lower.contains("accept") {
        "ACCEPT"
    } else {
        "RULE"
    };
    Rule {
        num,
        to: if port.is_empty() {
            "Anywhere".into()
        } else {
            format!("{}/{}", port, proto)
        },
        action: format!("{} (firewalld)", action),
        from: if source.is_empty() {
            "Anywhere".into()
        } else {
            source
        },
        kind: RuleKind::FirewalldRich(rule.to_string()),
    }
}

/// firewalld has no numbered rule table like ufw: expose ports, services and
/// rich rules (bans/drops included) as pseudo-rules for the UI.
pub fn parse_firewalld(ports: &str, services: &str, rich: &str) -> Vec<Rule> {
    let mut out = Vec::new();
    let mut num = 1u32;
    for port in ports.split_whitespace() {
        out.push(Rule {
            num,
            to: port.to_string(),
            action: "ALLOW (firewalld)".into(),
            from: "anywhere".into(),
            kind: RuleKind::FirewalldPort(port.to_string()),
        });
        num += 1;
    }
    for service in services.split_whitespace() {
        out.push(Rule {
            num,
            to: format!("{} (service)", service),
            action: "ALLOW (firewalld)".into(),
            from: "anywhere".into(),
            kind: RuleKind::FirewalldService(service.to_string()),
        });
        num += 1;
    }
    for rule in rich.lines().map(str::trim).filter(|l| !l.is_empty()) {
        out.push(parse_firewalld_rich(rule, num));
        num += 1;
    }
    out
}

pub fn firewalld_status(state: &str) -> String {
    if state.trim() == "running" {
        "Status: active (firewalld)".to_string()
    } else {
        "Status: inactive (firewalld)".to_string()
    }
}

/// Parsed output of a single `firewall-cmd --list-all` call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewalldAll {
    pub zone: String,
    pub active: bool,
    pub target: String,
    pub services: String,
    pub ports: String,
    pub rich_rules: Vec<String>,
}

/// Parse `firewall-cmd --list-all` output so one subprocess call yields the
/// zone status, target, ports, services and rich rules.
pub fn parse_firewalld_list_all(text: &str) -> FirewalldAll {
    let mut out = FirewalldAll::default();
    let mut first = true;
    let mut in_rich = false;
    for raw in text.lines() {
        let line = raw.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        if first {
            first = false;
            let head = line.trim();
            out.zone = head.split_whitespace().next().unwrap_or("").to_string();
            out.active = head.contains("(active)");
            continue;
        }
        if in_rich {
            out.rich_rules.push(line.trim().to_string());
            continue;
        }
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        let Some((key, value)) = trimmed.split_once(':') else {
            // A continuation line (e.g. a wrapped rich rule) without a key.
            if indent > 2 {
                out.rich_rules.push(trimmed.to_string());
            }
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "target" => out.target = value.to_string(),
            "services" => out.services = value.to_string(),
            "ports" => out.ports = value.to_string(),
            "rich rules" => {
                in_rich = true;
                if !value.is_empty() {
                    out.rich_rules.push(value.to_string());
                }
            }
            _ => {}
        }
    }
    out
}

/// Probe UFW once: `ufw status numbered` carries both the status line and the
/// numbered rule table.
fn probe_ufw() -> (bool, String, Vec<Rule>) {
    if cfg!(test) {
        return (false, String::new(), Vec::new());
    }
    match run(&["status", "numbered"]) {
        Ok(text) => {
            let first = text.lines().next().unwrap_or("").trim();
            let active = first.starts_with("Status: active");
            let status = if active {
                "Status: active".to_string()
            } else if first.is_empty() {
                "(ufw unavailable)".to_string()
            } else {
                first.to_string()
            };
            (active, status, parse_numbered(&text))
        }
        Err(e) => (false, format!("(ufw unavailable: {})", e), Vec::new()),
    }
}

/// Probe firewalld once: `firewall-cmd --list-all` yields status, target,
/// ports, services and rich rules in a single subprocess call.
fn probe_firewalld() -> (bool, String, Vec<Rule>) {
    if cfg!(test) || !have("firewall-cmd") {
        return (false, firewalld_status(""), Vec::new());
    }
    match firewall_cmd(&["--list-all"]) {
        Ok(text) => {
            let all = parse_firewalld_list_all(&text);
            let active = all.active || !all.zone.is_empty();
            let rules = parse_firewalld(&all.ports, &all.services, &all.rich_rules.join("\n"));
            (active, firewalld_status("running"), rules)
        }
        Err(_) => (false, firewalld_status("not running"), Vec::new()),
    }
}

/// Collect the active backend, its status and its rules with one probe per
/// candidate frontend (and only probing the second frontend when needed).
pub fn collect_snapshot() -> FirewallSnapshot {
    let ufw_present = have("ufw");
    let fw_present = have("firewall-cmd");
    let prefer = prefer_ufw();
    let mut ufw: Option<(bool, String, Vec<Rule>)> = None;
    let mut fw: Option<(bool, String, Vec<Rule>)> = None;
    if prefer {
        if ufw_present {
            ufw = Some(probe_ufw());
        }
        if !ufw.as_ref().map(|p| p.0).unwrap_or(false) && fw_present {
            fw = Some(probe_firewalld());
        }
    } else {
        if fw_present {
            fw = Some(probe_firewalld());
        }
        if !fw.as_ref().map(|p| p.0).unwrap_or(false) && ufw_present {
            ufw = Some(probe_ufw());
        }
    }
    let ufw_active = ufw.as_ref().map(|p| p.0).unwrap_or(false);
    let fw_active = fw.as_ref().map(|p| p.0).unwrap_or(false);
    let backend = select_backend(ufw_present, ufw_active, fw_present, fw_active, prefer);
    match backend {
        "ufw" => {
            let (active, status, rules) = ufw.unwrap_or_default();
            FirewallSnapshot {
                backend: "ufw".into(),
                status,
                active,
                rules,
            }
        }
        "firewalld" => {
            let (active, status, rules) = fw.unwrap_or_default();
            FirewallSnapshot {
                backend: "firewalld".into(),
                status,
                active,
                rules,
            }
        }
        _ => FirewallSnapshot {
            backend: "none".into(),
            status: "(no supported firewall frontend found)".into(),
            active: false,
            rules: Vec::new(),
        },
    }
}

/// Explain why firewall edits are unavailable, if they are.
pub fn manage_note() -> Option<&'static str> {
    if available() {
        None
    } else {
        Some("no supported firewall frontend found")
    }
}

pub fn status_text() -> String {
    collect_snapshot().status
}

pub fn rules() -> Vec<Rule> {
    collect_snapshot().rules
}

pub fn is_active() -> bool {
    collect_snapshot().active
}

fn service_target(port: &str, proto: &str) -> Option<String> {
    let trimmed = port.trim();
    if trimmed.is_empty() || trimmed.contains('/') {
        return None;
    }
    if proto != "tcp" || valid_rule_target(trimmed, proto) {
        return None;
    }
    if is_valid_service_name(trimmed) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

pub fn add_service(ctx: &mut Ctx, service: &str) -> Result<()> {
    let service = service.trim();
    if !is_valid_service_name(service) {
        return Err(anyhow!("invalid firewall service name '{}'", service));
    }
    let backend = backend();
    let result: Result<()> = match backend {
        "firewalld" => ctx
            .run_cmd(
                &format!("Allow service {} in firewalld", service),
                &[
                    "firewall-cmd",
                    "--permanent",
                    &format!("--add-service={}", service),
                ],
            )
            .and_then(|_| {
                ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"])
                    .map(|_| ())
            }),
        "ufw" => {
            if let Some(svc) = lookup_service(service) {
                let mut res = Ok(());
                for &port in svc.ufw_ports {
                    res = ctx.run_cmd(
                        &format!("Allow {} in UFW (service {})", port, svc.name),
                        &["ufw", "allow", port],
                    );
                    if res.is_err() {
                        break;
                    }
                }
                res
            } else {
                ctx.run_cmd(
                    &format!("Allow service {} in UFW", service),
                    &["ufw", "allow", service],
                )
            }
        }
        _ => Err(anyhow!("no supported firewall frontend found")),
    };
    audit_firewall("add-service", service, &result, ctx.dry_run);
    result
}

fn rule_removed_for_service(rule: &Rule, service: &str) -> bool {
    if rule_service_name(rule)
        .map(|name| name.eq_ignore_ascii_case(service))
        .unwrap_or(false)
    {
        return true;
    }
    lookup_service(service)
        .map(|svc| rule_matches_service(rule, svc))
        .unwrap_or(false)
}

fn service_covers_ssh(service: &str, ssh_port: u16) -> bool {
    service.eq_ignore_ascii_case("ssh")
        || lookup_service(service)
            .map(|svc| {
                svc.ufw_ports
                    .iter()
                    .any(|spec| port_spec_covers_port(spec, ssh_port))
            })
            .unwrap_or(false)
}

/// Refuse service removals that would remove the active SSH client's last
/// usable allow rule. A blanket rule or one specifically allowing the client
/// and not removed by this batch is sufficient to keep the session reachable.
fn guard_service_removals(
    remove: &[&str],
    ssh_port: &str,
    ssh_active: bool,
    client_ip: Option<&str>,
    current_rules: &[Rule],
) -> Result<()> {
    if !ssh_active {
        return Ok(());
    }
    let Ok(ssh_port_number) = ssh_port.trim().parse::<u16>() else {
        return Err(anyhow!(
            "refusing to remove firewall services during an active SSH session: invalid SSH port '{}'",
            ssh_port
        ));
    };
    let dangerous: Vec<&str> = remove
        .iter()
        .copied()
        .filter(|service| service_covers_ssh(service, ssh_port_number))
        .collect();
    if dangerous.is_empty() {
        return Ok(());
    }
    let ssh_remains_allowed = current_rules.iter().any(|rule| {
        if !is_ssh_rule(rule, ssh_port)
            || remove
                .iter()
                .any(|service| rule_removed_for_service(rule, service))
        {
            return false;
        }
        is_blanket(&rule.from)
            || client_ip
                .map(|client| normalise_ip(&rule.from) == normalise_ip(client))
                .unwrap_or(false)
    });
    if ssh_remains_allowed {
        return Ok(());
    }
    Err(anyhow!(
        "refusing to remove firewall service(s) {} during an active SSH session: SSH port {} would lose its allow rule",
        dangerous.join(", "),
        ssh_port_number
    ))
}

pub fn remove_service(ctx: &mut Ctx, service: &str) -> Result<()> {
    let service = service.trim();
    if !is_valid_service_name(service) {
        return Err(anyhow!("invalid firewall service name '{}'", service));
    }
    let ssh_active = crate::sys::current_ssh_client_raw().is_some();
    let client_ip = if ssh_active {
        crate::sys::current_ssh_client_ip()
    } else {
        None
    };
    let current_rules = if ssh_active {
        collect_snapshot().rules
    } else {
        Vec::new()
    };
    guard_service_removals(
        &[service],
        &ctx.ssh_port_effective,
        ssh_active,
        client_ip.as_deref(),
        &current_rules,
    )?;
    let backend = backend();
    let result: Result<()> = match backend {
        "firewalld" => ctx
            .run_cmd(
                &format!("Remove service {} from firewalld", service),
                &[
                    "firewall-cmd",
                    "--permanent",
                    &format!("--remove-service={}", service),
                ],
            )
            .and_then(|_| {
                ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"])
                    .map(|_| ())
            }),
        "ufw" => {
            if let Some(svc) = lookup_service(service) {
                let mut res = Ok(());
                for &port in svc.ufw_ports {
                    res = ctx.run_cmd(
                        &format!("Delete UFW allow {} (service {})", port, svc.name),
                        &["ufw", "delete", "allow", port],
                    );
                    if res.is_err() {
                        break;
                    }
                }
                res
            } else {
                ctx.run_cmd(
                    &format!("Delete UFW allow for service {}", service),
                    &["ufw", "delete", "allow", service],
                )
            }
        }
        _ => Err(anyhow!("no supported firewall frontend found")),
    };
    audit_firewall("remove-service", service, &result, ctx.dry_run);
    result
}

fn firewalld_port_rule_matches_spec(rule: &Rule, spec: &str) -> bool {
    let RuleKind::FirewalldPort(port_spec) = &rule.kind else {
        return false;
    };
    let from = rule.from.trim();
    if !(from.is_empty() || from.eq_ignore_ascii_case("anywhere")) {
        return false;
    }
    let normalize = |s: &str| {
        let s = s.trim().to_ascii_lowercase().replace(':', "-");
        if s.contains('/') {
            s
        } else {
            format!("{}/tcp", s)
        }
    };
    normalize(port_spec) == normalize(spec)
}

/// firewalld arguments to close a service. A matching `FirewalldService` rule
/// removes the service; a blanket port rule backing one of the service's UFW
/// ports removes that port too. When there is no service rule and no matching
/// port rule, the service name itself is removed as a fallback.
pub fn firewalld_remove_args_for_service(service: &str, current_rules: &[Rule]) -> Vec<String> {
    let service = service.trim();
    let has_service_rule = current_rules.iter().any(|rule| {
        matches!(&rule.kind, RuleKind::FirewalldService(name) if name.trim().eq_ignore_ascii_case(service))
    });
    let mut port_args: Vec<String> = Vec::new();
    let mut has_port_rule = false;
    if let Some(svc) = lookup_service(service) {
        for &spec in svc.ufw_ports {
            for rule in current_rules {
                if firewalld_port_rule_matches_spec(rule, spec) {
                    has_port_rule = true;
                    if let RuleKind::FirewalldPort(port_spec) = &rule.kind {
                        let arg = format!("--remove-port={}", port_spec.trim());
                        if !port_args.contains(&arg) {
                            port_args.push(arg);
                        }
                    }
                }
            }
        }
    }
    let mut args = Vec::new();
    if has_service_rule || !has_port_rule {
        args.push(format!("--remove-service={}", service));
    }
    args.extend(port_args);
    args
}

/// Build the `firewall-cmd` commands needed to apply a batch of service
/// additions/removals. `firewall-cmd` rejects mixing `--remove-service`,
/// `--remove-port` and `--add-service` in a single invocation, so every
/// distinct action option gets its own `--permanent` command, followed by one
/// `--reload` when anything changed.
pub fn firewalld_service_batch_commands(
    add: &[&str],
    remove: &[&str],
    current_rules: &[Rule],
) -> Vec<Vec<String>> {
    let mut remove_services: Vec<String> = Vec::new();
    let mut remove_ports: Vec<String> = Vec::new();
    for name in remove {
        for arg in firewalld_remove_args_for_service(name, current_rules) {
            if arg.starts_with("--remove-port=") {
                if !remove_ports.contains(&arg) {
                    remove_ports.push(arg);
                }
            } else if !remove_services.contains(&arg) {
                remove_services.push(arg);
            }
        }
    }
    let mut add_services: Vec<String> = Vec::new();
    for name in add {
        let arg = format!("--add-service={}", name.trim());
        if !add_services.contains(&arg) {
            add_services.push(arg);
        }
    }
    let base = ["firewall-cmd", "--permanent"];
    let mut commands: Vec<Vec<String>> = Vec::new();
    for group in [&remove_services, &remove_ports, &add_services] {
        if group.is_empty() {
            continue;
        }
        let mut argv: Vec<String> = base.iter().map(|s| s.to_string()).collect();
        argv.extend(group.iter().cloned());
        commands.push(argv);
    }
    if !commands.is_empty() {
        commands.push(vec!["firewall-cmd".to_string(), "--reload".to_string()]);
    }
    commands
}

fn apply_firewalld_services(
    ctx: &mut Ctx,
    add: &[&str],
    remove: &[&str],
    current_rules: &[Rule],
) -> Result<()> {
    for argv in firewalld_service_batch_commands(add, remove, current_rules) {
        let desc = if argv.iter().any(|a| a == "--reload") {
            "Reload firewalld".to_string()
        } else {
            format!(
                "Apply firewall services in firewalld: {}",
                argv[2..].join(" ")
            )
        };
        ctx.run_cmd(&desc, &argv)?;
    }
    Ok(())
}

fn apply_ufw_services(ctx: &mut Ctx, add: &[&str], remove: &[&str]) -> Result<()> {
    for name in remove {
        if let Some(svc) = lookup_service(name) {
            for &port in svc.ufw_ports {
                ctx.run_cmd(
                    &format!("Delete UFW allow {} (service {})", port, svc.name),
                    &["ufw", "delete", "allow", port],
                )?;
            }
        } else {
            ctx.run_cmd(
                &format!("Delete UFW allow for service {}", name),
                &["ufw", "delete", "allow", name],
            )?;
        }
    }
    for name in add {
        if let Some(svc) = lookup_service(name) {
            for &port in svc.ufw_ports {
                ctx.run_cmd(
                    &format!("Allow {} in UFW (service {})", port, svc.name),
                    &["ufw", "allow", port],
                )?;
            }
        } else {
            ctx.run_cmd(
                &format!("Allow service {} in UFW", name),
                &["ufw", "allow", name],
            )?;
        }
    }
    Ok(())
}

/// Apply a batch of firewall service additions/removals in one pass: the
/// backend is resolved once, service names are validated up front and
/// firewalld is reloaded once at the end.
pub fn apply_services_batch(
    ctx: &mut Ctx,
    add: &[String],
    remove: &[String],
    current_rules: &[Rule],
) -> Result<()> {
    let add: Vec<&str> = add.iter().map(|s| s.trim()).collect();
    let remove: Vec<&str> = remove.iter().map(|s| s.trim()).collect();
    for name in add.iter().chain(remove.iter()) {
        if !is_valid_service_name(name) {
            return Err(anyhow!("invalid firewall service name '{}'", name));
        }
    }
    if add.is_empty() && remove.is_empty() {
        return Ok(());
    }
    let ssh_active = crate::sys::current_ssh_client_raw().is_some();
    let client_ip = if ssh_active {
        crate::sys::current_ssh_client_ip()
    } else {
        None
    };
    guard_service_removals(
        &remove,
        &ctx.ssh_port_effective,
        ssh_active,
        client_ip.as_deref(),
        current_rules,
    )?;
    let backend = backend();
    let result: Result<()> = match backend {
        "firewalld" => apply_firewalld_services(ctx, &add, &remove, current_rules),
        "ufw" => apply_ufw_services(ctx, &add, &remove),
        _ => Err(anyhow!("no supported firewall frontend found")),
    };
    for name in &remove {
        audit_firewall("remove-service", name, &result, ctx.dry_run);
    }
    for name in &add {
        audit_firewall("add-service", name, &result, ctx.dry_run);
    }
    result
}

fn add_rule_service(ctx: &mut Ctx, service: &str, from: Option<&str>) -> Result<()> {
    let service = service.trim();
    let from = from.map(str::trim).filter(|f| !f.is_empty());
    if let Some(from) = from {
        if !valid_ip(from) {
            return Err(anyhow!("'{}' is not a valid source address", from));
        }
        let Some(svc) = lookup_service(service) else {
            return Err(anyhow!(
                "unknown firewall service '{}' for a source-restricted rule (use a port spec like 80/tcp)",
                service
            ));
        };
        let mut result = Ok(());
        for &port_spec in svc.ufw_ports {
            let (port, proto) = port_spec.split_once('/').unwrap_or((port_spec, "tcp"));
            result = add_rule_port(ctx, port, proto, Some(from));
            if result.is_err() {
                break;
            }
        }
        return result;
    }
    add_service(ctx, service)
}

pub fn add_rule(ctx: &mut Ctx, port: &str, proto: &str, from: Option<&str>) -> Result<()> {
    let proto = if proto.is_empty() { "tcp" } else { proto };
    if let Some(service) = service_target(port, proto) {
        return add_rule_service(ctx, &service, from);
    }
    add_rule_port(ctx, port, proto, from)
}

fn add_rule_port(ctx: &mut Ctx, port: &str, proto: &str, from: Option<&str>) -> Result<()> {
    let proto = if proto.is_empty() { "tcp" } else { proto };
    if !valid_rule_target(port, proto) {
        return Err(anyhow!(
            "invalid firewall port '{}' or protocol '{}' (use e.g. 80/tcp or 9000:9010/udp)",
            port,
            proto
        ));
    }
    if let Some(from) = from.map(str::trim).filter(|f| !f.is_empty()) {
        if !valid_ip(from) {
            return Err(anyhow!("'{}' is not a valid source address", from));
        }
    }
    let result: Result<()> = if backend() == "ufw" {
        let ports = normalize_ufw_ports(port);
        let mut args: Vec<String> = vec!["allow".into()];
        if let Some(from) = from.map(str::trim).filter(|f| !f.is_empty()) {
            args.extend([
                "from".into(),
                from.to_string(),
                "to".into(),
                "any".into(),
                "port".into(),
                ports,
                "proto".into(),
                proto.to_string(),
            ]);
        } else {
            args.push(format!("{}/{}", ports, proto));
        }
        let mut full: Vec<String> = vec!["ufw".to_string()];
        full.extend(args);
        ctx.run_cmd(
            &format!("Allow {} {}/{}", from.unwrap_or("any"), port, proto),
            &full,
        )
    } else if backend() == "firewalld" {
        let mut args: Vec<String> = vec!["firewall-cmd".into(), "--permanent".into()];
        if let Some(from) = from.map(str::trim).filter(|f| !f.is_empty()) {
            for spec in firewalld_port_specs(port, proto) {
                let port = spec.split('/').next().unwrap_or(&spec);
                args.push(format!(
                    "--add-rich-rule=rule family=\"{}\" source address=\"{}\" port port=\"{}\" protocol=\"{}\" accept",
                    firewalld_family(from),
                    from,
                    port,
                    proto
                ));
            }
        } else {
            for spec in firewalld_port_specs(port, proto) {
                args.push(format!("--add-port={}", spec));
            }
        }
        ctx.run_cmd(&format!("Allow {}/{} in firewalld", port, proto), &args)
            .and_then(|_| {
                ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"])
                    .map(|_| ())
            })
    } else {
        Err(anyhow!("no supported firewall frontend found"))
    };
    audit::append(
        "firewall",
        "add-rule",
        format!("{}/{}", port, proto),
        result.is_ok(),
        result
            .as_ref()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "allowed".into()),
    );
    result
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FwAction {
    Allow,
    Deny,
    Limit,
}

impl FwAction {
    pub fn word(self) -> &'static str {
        match self {
            FwAction::Allow => "allow",
            FwAction::Deny => "deny",
            FwAction::Limit => "limit",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSpec {
    pub action: FwAction,
    pub port: String,
    pub proto: String,
    pub from: Option<String>,
    /// Set when the target was a named service (e.g. `http`, `dns`) instead of
    /// a numeric port or range.
    pub service: Option<String>,
}

pub fn valid_ip_or_cidr(text: &str) -> bool {
    if let Some((ip, prefix)) = text.split_once('/') {
        match (ip.parse::<std::net::IpAddr>(), prefix.parse::<u8>()) {
            (Ok(std::net::IpAddr::V4(_)), Ok(p)) => p <= 32,
            (Ok(std::net::IpAddr::V6(_)), Ok(p)) => p <= 128,
            _ => false,
        }
    } else {
        text.parse::<std::net::IpAddr>().is_ok()
    }
}

/// Parse `<port>[/proto]`, `<port>[/proto] from <src>`, `deny <port>[/proto]`
/// or `limit <port>[/proto]`, with strict port/range/proto/CIDR validation.
pub fn parse_rule_spec(text: &str) -> Result<RuleSpec, String> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.is_empty() {
        return Err("empty rule".into());
    }
    let mut idx = 0usize;
    let action = match tokens[0].to_ascii_lowercase().as_str() {
        "allow" => {
            idx = 1;
            FwAction::Allow
        }
        "deny" | "reject" | "drop" => {
            idx = 1;
            FwAction::Deny
        }
        "limit" => {
            idx = 1;
            FwAction::Limit
        }
        _ => FwAction::Allow,
    };
    let Some(target) = tokens.get(idx) else {
        return Err("missing port (for example 443/tcp)".into());
    };
    let (port, proto, service) = match target.split_once('/') {
        Some((p, proto)) => {
            let (port, proto) = (p.trim(), proto.trim());
            if !valid_rule_target(port, proto) {
                return Err(format!(
                    "invalid port '{}' or protocol '{}' (use e.g. 80/tcp, 9000:9010/udp)",
                    port, proto
                ));
            }
            (port.to_string(), proto.to_string(), None)
        }
        None => {
            let port = target.trim();
            if valid_rule_target(port, "tcp") {
                (port.to_string(), "tcp".to_string(), None)
            } else if is_valid_service_name(port) {
                (port.to_string(), "tcp".to_string(), Some(port.to_string()))
            } else {
                return Err(format!(
                    "invalid port or service '{}' (use e.g. http, 443/tcp, 9000:9010/udp)",
                    port
                ));
            }
        }
    };
    idx += 1;
    let mut from = None;
    if idx < tokens.len() {
        if tokens[idx] != "from" || idx + 2 != tokens.len() {
            return Err("expected optional 'from <src_ip_or_cidr>'".into());
        }
        let src = tokens[idx + 1];
        if !valid_ip_or_cidr(src) {
            return Err(format!("invalid source address '{}'", src));
        }
        from = Some(src.to_string());
    }
    Ok(RuleSpec {
        action,
        port,
        proto,
        from,
        service,
    })
}

fn audit_firewall(action: &str, target: &str, result: &Result<()>, dry_run: bool) {
    let detail = match result {
        Ok(()) => {
            if dry_run {
                "dry-run".to_string()
            } else {
                "ok".to_string()
            }
        }
        Err(e) => e.to_string(),
    };
    audit::append("firewall", action, target, result.is_ok(), detail);
}

/// Apply one parsed rule through UFW or firewalld.
pub fn apply_rule_spec(ctx: &mut Ctx, spec: &RuleSpec) -> Result<()> {
    if let Some(service) = &spec.service {
        if spec.action == FwAction::Allow && spec.from.is_none() {
            return add_service(ctx, service);
        }
        let Some(svc) = lookup_service(service) else {
            return Err(anyhow!(
                "unknown firewall service '{}' (use a port spec for that rule)",
                service
            ));
        };
        let mut result = Ok(());
        for &port_spec in svc.ufw_ports {
            let (port, proto) = port_spec.split_once('/').unwrap_or((port_spec, "tcp"));
            let expanded = RuleSpec {
                action: spec.action,
                port: port.to_string(),
                proto: proto.to_string(),
                from: spec.from.clone(),
                service: None,
            };
            result = apply_rule_spec(ctx, &expanded);
            if result.is_err() {
                break;
            }
        }
        return result;
    }
    let target = format!(
        "{} {}/{}{}",
        spec.action.word(),
        spec.port,
        spec.proto,
        spec.from
            .as_deref()
            .map(|f| format!(" from {}", f))
            .unwrap_or_default()
    );
    let result: Result<()> = if backend() == "ufw" {
        let ports = normalize_ufw_ports(&spec.port);
        let mut argv: Vec<String> = vec!["ufw".into(), spec.action.word().into()];
        if let Some(from) = &spec.from {
            argv.extend([
                "from".into(),
                from.clone(),
                "to".into(),
                "any".into(),
                "port".into(),
                ports,
                "proto".into(),
                spec.proto.clone(),
            ]);
        } else {
            argv.push(format!("{}/{}", ports, spec.proto));
        }
        ctx.run_cmd(&format!("Firewall: {}", target), &argv)
    } else if backend() == "firewalld" {
        if spec.action == FwAction::Allow && spec.from.is_none() {
            let mut argv: Vec<String> = vec!["firewall-cmd".into(), "--permanent".into()];
            for port_spec in firewalld_port_specs(&spec.port, &spec.proto) {
                argv.push(format!("--add-port={}", port_spec));
            }
            ctx.run_cmd(&format!("Firewall: {}", target), &argv)
                .and_then(|_| {
                    ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"])
                        .map(|_| ())
                })
        } else {
            let family = spec.from.as_deref().map(firewalld_family).unwrap_or("ipv4");
            let source = spec
                .from
                .as_deref()
                .map(|f| format!(" source address=\"{}\"", f))
                .unwrap_or_default();
            let mut argv: Vec<String> = vec!["firewall-cmd".into(), "--permanent".into()];
            for port_spec in firewalld_port_specs(&spec.port, &spec.proto) {
                let port = port_spec.split('/').next().unwrap_or(&port_spec);
                let tail = match spec.action {
                    FwAction::Allow => "accept".to_string(),
                    FwAction::Deny => "drop".to_string(),
                    FwAction::Limit => "limit value=\"6/m\" accept".to_string(),
                };
                argv.push(format!(
                    "--add-rich-rule=rule family=\"{}\"{} port port=\"{}\" protocol=\"{}\" {}",
                    family, source, port, spec.proto, tail
                ));
            }
            ctx.run_cmd(&format!("Firewall: {}", target), &argv)
                .and_then(|_| {
                    ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"])
                        .map(|_| ())
                })
        }
    } else {
        Err(anyhow!("no supported firewall frontend found"))
    };
    audit_firewall("rule", &target, &result, ctx.dry_run);
    result
}

/// UFW command plan for enabling: the SSH port is always allowed first.
pub fn enable_ufw_commands(ssh_port: &str) -> Vec<Vec<String>> {
    vec![
        vec!["ufw".into(), "allow".into(), format!("{}/tcp", ssh_port)],
        vec!["ufw".into(), "--force".into(), "enable".into()],
    ]
}

/// Enable/disable the active firewall. UFW is pre-allowed for SSH before the
/// enable so a single keystroke can never lock the operator out.
pub fn set_firewall_enabled(ctx: &mut Ctx, enable: bool, ssh_port: &str) -> Result<()> {
    let result: Result<()> = if backend() == "ufw" {
        if enable {
            let mut res = Ok(());
            for argv in enable_ufw_commands(ssh_port) {
                let is_enable = argv.iter().any(|a| a == "--force");
                let desc = if is_enable {
                    "Enable UFW (SSH already allowed)".to_string()
                } else {
                    format!("Pre-allow SSH port {}/tcp in UFW", ssh_port)
                };
                res = ctx.run_cmd(&desc, &argv);
                if res.is_err() {
                    break;
                }
            }
            res
        } else {
            ctx.run_cmd("Disable UFW", &["ufw", "disable"])
        }
    } else if backend() == "firewalld" {
        if enable {
            ctx.run_cmd(
                "Enable and start firewalld",
                &["systemctl", "enable", "--now", "firewalld"],
            )
            .and_then(|_| {
                ctx.run_cmd(
                    &format!("Pre-allow SSH port {}/tcp in firewalld", ssh_port),
                    &[
                        "firewall-cmd",
                        "--permanent",
                        &format!("--add-port={}/tcp", ssh_port),
                    ],
                )
            })
            .and_then(|_| ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"]))
        } else {
            ctx.run_cmd("Stop firewalld", &["systemctl", "stop", "firewalld"])
        }
    } else {
        Err(anyhow!("no supported firewall frontend found"))
    };
    audit_firewall(
        if enable { "enable" } else { "disable" },
        "firewall",
        &result,
        ctx.dry_run,
    );
    result
}

/// Set the default incoming policy (`deny` or `reject`).
pub fn set_default_incoming(ctx: &mut Ctx, policy: &str) -> Result<()> {
    let policy = policy.trim().to_ascii_lowercase();
    if !matches!(policy.as_str(), "deny" | "reject") {
        return Err(anyhow!("policy must be deny or reject"));
    }
    let result: Result<()> = if backend() == "ufw" {
        ctx.run_cmd(
            &format!("Set UFW default incoming {}", policy),
            &["ufw", "default", &policy, "incoming"],
        )
    } else if backend() == "firewalld" {
        let zone = if ctx.dry_run {
            "public".to_string()
        } else {
            Command::new("firewall-cmd")
                .arg("--get-default-zone")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|z| !z.is_empty())
                .unwrap_or_else(|| "public".to_string())
        };
        let target = if policy == "reject" {
            "%%REJECT%%"
        } else {
            "DROP"
        };
        ctx.run_cmd(
            &format!("Set firewalld {} target {}", zone, target),
            &[
                "firewall-cmd",
                "--permanent",
                &format!("--zone={}", zone),
                &format!("--set-target={}", target),
            ],
        )
        .and_then(|_| {
            ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"])
                .map(|_| ())
        })
    } else {
        Err(anyhow!("no supported firewall frontend found"))
    };
    audit_firewall("default-incoming", &policy, &result, ctx.dry_run);
    result
}

/// Remove a ban/drop rule for one address (UFW deny rule or firewalld rich drop).
pub fn unban_ip(ctx: &mut Ctx, ip: &str) -> Result<()> {
    let ip = normalise_ip(ip);
    if !valid_ip(&ip) {
        return Err(anyhow!("'{}' is not a valid IP address", ip));
    }
    let result: Result<()> = if backend() == "ufw" {
        ctx.run_cmd(
            &format!("Unban {}", ip),
            &["ufw", "delete", "deny", "from", &ip],
        )
    } else if backend() == "firewalld" {
        let rich = firewalld_ban_rule(&ip)?;
        ctx.run_cmd(
            &format!("Unban {} in firewalld", ip),
            &[
                "firewall-cmd",
                "--permanent",
                &format!("--remove-rich-rule={}", rich),
            ],
        )
        .and_then(|_| {
            ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"])
                .map(|_| ())
        })
    } else {
        Err(anyhow!("no supported firewall frontend found"))
    };
    audit_firewall("unban", &ip, &result, ctx.dry_run);
    result
}

pub fn firewalld_family(ip: &str) -> &'static str {
    if ip
        .parse::<std::net::IpAddr>()
        .map(|a| a.is_ipv6())
        .unwrap_or(false)
    {
        "ipv6"
    } else {
        "ipv4"
    }
}

pub fn firewalld_ban_rule(ip: &str) -> Result<String> {
    let ip = normalise_ip(ip);
    if !valid_ip(&ip) {
        return Err(anyhow!("'{}' is not a valid IP address", ip));
    }
    Ok(format!(
        "rule family=\"{}\" source address=\"{}\" drop",
        firewalld_family(&ip),
        ip
    ))
}

pub fn delete_rule(ctx: &mut Ctx, rule: &Rule) -> Result<()> {
    let ssh_port = ctx.ssh_port_effective.clone();
    let client = crate::sys::current_ssh_client_ip();
    guard_delete(rule, &ssh_port, client.as_deref())?;
    let result: Result<()> = match &rule.kind {
        RuleKind::Ufw => {
            // Re-read the live table: if anything was added or removed since
            // the UI snapshot, rule #N may now be a different (possibly SSH)
            // rule.
            let fresh = match run(&["status", "numbered"]) {
                Ok(text) => parse_numbered(&text),
                Err(e) => {
                    return Err(anyhow!(
                        "cannot re-read firewall rules before deleting ({}); nothing was deleted",
                        e
                    ))
                }
            };
            let Some(confirmed) = find_same_rule(&fresh, rule) else {
                return Err(anyhow!(
                    "firewall rule #{} changed since the list was loaded; refresh and retry",
                    rule.num
                ));
            };
            guard_delete(&confirmed, &ssh_port, client.as_deref())?;
            let num = confirmed.num.to_string();
            ctx.run_cmd(
                &format!("Delete firewall rule #{}", confirmed.num),
                &["ufw", "--force", "delete", &num],
            )
        }
        _ => {
            if !rules().iter().any(|r| r.kind == rule.kind) {
                return Err(anyhow!(
                    "firewall rule changed since the list was loaded; refresh and retry"
                ));
            }
            let spec = match &rule.kind {
                RuleKind::FirewalldPort(p) => format!("--remove-port={}", p),
                RuleKind::FirewalldService(svc) => format!("--remove-service={}", svc),
                RuleKind::FirewalldRich(r) => format!("--remove-rich-rule={}", r),
                RuleKind::Ufw => unreachable!(),
            };
            ctx.run_cmd(
                &format!("Delete firewalld rule {}", spec),
                &["firewall-cmd", "--permanent", &spec],
            )
            .and_then(|_| {
                ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"])
                    .map(|_| ())
            })
        }
    };
    audit::append(
        "firewall",
        "delete-rule",
        format!("#{} {}", rule.num, rule.to),
        result.is_ok(),
        result
            .as_ref()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "deleted".into()),
    );
    result
}

pub fn ban_ip(ctx: &mut Ctx, ip: &str) -> Result<()> {
    guard_ban(ip, crate::sys::current_ssh_client_ip().as_deref())?;
    let result: Result<()> = if backend() == "ufw" {
        ctx.run_cmd(
            &format!("Ban {}", ip),
            &["ufw", "insert", "1", "deny", "from", ip],
        )
    } else if backend() == "firewalld" {
        let rich = firewalld_ban_rule(ip)?;
        ctx.run_cmd(
            &format!("Ban {} in firewalld", ip),
            &[
                "firewall-cmd",
                "--permanent",
                &format!("--add-rich-rule={}", rich),
            ],
        )
        .and_then(|_| {
            ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"])
                .map(|_| ())
        })
    } else {
        Err(anyhow!("no supported firewall frontend found"))
    };
    audit::append(
        "firewall",
        "ban",
        ip,
        result.is_ok(),
        result
            .as_ref()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "banned".into()),
    );
    result
}

/// Firewalld rich-rule argv that drops a port on both IPv4 and IPv6.
fn firewalld_block_port_args(port: u16, proto: &str) -> Vec<String> {
    let mut argv: Vec<String> = vec!["firewall-cmd".to_string(), "--permanent".to_string()];
    for family in ["ipv4", "ipv6"] {
        argv.push(format!(
            "--add-rich-rule=rule family=\"{}\" port port=\"{}\" protocol=\"{}\" drop",
            family, port, proto
        ));
    }
    argv
}

pub fn block_port(ctx: &mut Ctx, port: u16, proto: &str) -> Result<()> {
    let ssh = ctx.ssh_port_effective.trim();
    if !ssh.is_empty() && port.to_string() == ssh {
        return Err(anyhow!(
            "refusing to block port {}: it carries the active SSH session",
            port
        ));
    }
    let result: Result<()> = if backend() == "ufw" {
        ctx.run_cmd(
            &format!("Block {}/{}", port, proto),
            &["ufw", "deny", &format!("{}/{}", port, proto)],
        )
    } else if backend() == "firewalld" {
        let argv = firewalld_block_port_args(port, proto);
        ctx.run_cmd(&format!("Block {}/{} in firewalld", port, proto), &argv)
            .and_then(|_| {
                ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"])
                    .map(|_| ())
            })
    } else {
        Err(anyhow!("no supported firewall frontend found"))
    };
    audit::append(
        "firewall",
        "block-port",
        format!("{}/{}", port, proto),
        result.is_ok(),
        result
            .as_ref()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "blocked".into()),
    );
    result
}

pub fn ping_disabled() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv4/icmp_echo_ignore_all")
        .map(|t| t.trim() == "1")
        .unwrap_or(false)
}

/// Whether firewalld is the live active backend (not merely installed).
pub fn firewalld_running() -> bool {
    firewalld_active()
}

pub fn ipv6_enabled() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6")
        .map(|t| t.trim() != "1")
        .unwrap_or(false)
}

/// Persistent sysctl drop-in for disabling ICMP echo replies on IPv4 and IPv6.
fn ping_disabled_sysctl_content() -> &'static str {
    "net.ipv4.icmp_echo_ignore_all=1\nnet.ipv6.icmp.echo_ignore_all=1\n"
}

pub fn set_ping_disabled(ctx: &mut Ctx, disable: bool) -> Result<()> {
    let path = "/etc/sysctl.d/99-temper-icmp.conf";
    let value = if disable { "1" } else { "0" };
    let result = (|| -> Result<()> {
        if disable {
            ctx.write_config_file(path, 0o644, ping_disabled_sysctl_content());
        } else {
            ctx.remove_file(path);
        }
        ctx.run_cmd(
            if disable {
                "Disable IPv4 ICMP echo replies"
            } else {
                "Enable IPv4 ICMP echo replies"
            },
            &[
                "sysctl",
                "-w",
                &format!("net.ipv4.icmp_echo_ignore_all={}", value),
            ],
        )?;
        let _ = ctx.run_cmd(
            if disable {
                "Disable IPv6 ICMP echo replies"
            } else {
                "Enable IPv6 ICMP echo replies"
            },
            &[
                "sysctl",
                "-w",
                &format!("net.ipv6.icmp.echo_ignore_all={}", value),
            ],
        );
        if backend() == "firewalld" && firewalld_active() {
            let arg = if disable {
                "--add-icmp-block=echo-request"
            } else {
                "--remove-icmp-block=echo-request"
            };
            let _ = ctx.run_cmd(
                "Update firewalld ICMP block",
                &["firewall-cmd", "--permanent", arg],
            );
            let _ = ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"]);
        }
        Ok(())
    })();
    audit::append(
        "firewall",
        "icmp-echo",
        if disable { "disabled" } else { "enabled" },
        result.is_ok(),
        result
            .as_ref()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "updated".into()),
    );
    result
}

pub fn docker_guard_status() -> String {
    if !have("systemctl") {
        return "n/a".to_string();
    }
    let out = Command::new("systemctl")
        .args(["is-active", "temper-docker-firewall.service"])
        .output();
    match out {
        Ok(o) if String::from_utf8_lossy(&o.stdout).trim() == "active" => {
            "guard active".to_string()
        }
        Ok(o) if String::from_utf8_lossy(&o.stdout).trim() == "inactive" => {
            "guard inactive".to_string()
        }
        _ => "guard not installed".to_string(),
    }
}

/// Install and enable a firewall backend (ufw on Debian/Ubuntu, firewalld on
/// the RHEL family), protecting the SSH port before it is enabled.
pub fn install_firewall(ctx: &mut Ctx, ssh_port: &str) -> Result<String> {
    let ufw_present = have("ufw");
    let fw_present = have("firewall-cmd");
    let target = select_backend(
        ufw_present,
        ufw_present && ufw_active(),
        fw_present,
        fw_present && firewalld_active(),
        ctx.env.os_family == "debian",
    );
    if target == "ufw" || (target == "none" && ctx.env.os_family == "debian") {
        crate::sys::pkg::pm_install(ctx, &["ufw".to_string()])?;
        for args in enable_ufw_commands(ssh_port) {
            ctx.run_cmd("Enable ufw", &args)?;
        }
    } else {
        crate::sys::pkg::pm_install(ctx, &["firewalld".to_string()])?;
        ctx.run_cmd(
            "Enable firewalld",
            &["systemctl", "enable", "--now", "firewalld"],
        )?;
        let port_spec = format!("--add-port={}/tcp", ssh_port);
        ctx.run_cmd(
            "Allow SSH",
            &["firewall-cmd", "--permanent", port_spec.as_str()],
        )?;
        ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"])?;
    }
    audit::append(
        "firewall",
        "install",
        "firewall",
        true,
        if ctx.dry_run { "dry-run" } else { "installed" },
    );
    Ok(if ctx.dry_run {
        "[dry-run] would install and enable the firewall".into()
    } else {
        "Firewall installed and enabled".into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = "\
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere
[ 2] 80,443/tcp                 ALLOW IN    Anywhere
[ 3] 5432/tcp                   DENY IN     203.0.113.9
[ 4] Anywhere                   DENY IN     198.51.100.7
";

    #[test]
    fn parses_numbered_ufw_output() {
        let rows = parse_numbered(STATUS);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].num, 1);
        assert_eq!(rows[0].port(), Some(22));
        assert_eq!(rows[0].proto(), "tcp");
        assert!(rows[0].allows());
        assert_eq!(rows[1].port(), Some(80));
        assert!(!rows[2].allows());
        assert_eq!(rows[2].from, "203.0.113.9");
        assert_eq!(rows[3].to, "Anywhere");
    }

    #[test]
    fn parses_firewalld_ports_services_and_rich_rules() {
        let rows = parse_firewalld(
            "80/tcp 443/tcp 1025-65535/udp",
            "ssh dhcpv6-client",
            "rule family=\"ipv4\" source address=\"203.0.113.9\" drop\nrule family=\"ipv4\" source address=\"198.51.100.7\" port port=\"8080\" protocol=\"tcp\" accept",
        );
        assert_eq!(rows.len(), 7);
        assert_eq!(rows[0].to, "80/tcp");
        assert!(rows[0].allows());
        assert_eq!(rows[0].port(), Some(80));
        assert_eq!(rows[3].to, "ssh (service)");
        assert_eq!(rows[5].action, "DROP (firewalld)");
        assert_eq!(rows[5].from, "203.0.113.9");
        assert_eq!(rows[6].to, "8080/tcp");
        assert_eq!(rows[6].from, "198.51.100.7");
        assert_eq!(firewalld_status("running"), "Status: active (firewalld)");
        assert_eq!(
            firewalld_status("not running"),
            "Status: inactive (firewalld)"
        );
    }

    #[test]
    fn parses_firewall_cmd_list_all_single_call() {
        let text = "\
public (active)
  target: default
  icmp-block-inversion: no
  interfaces: eth0
  sources:
  services: ssh dhcpv6-client
  ports: 80/tcp 443/tcp
  protocols:
  masquerade: no
  forward-ports:
  source-ports:
  icmp-blocks: echo-request
  rich rules:
\trule family=\"ipv4\" source address=\"203.0.113.9\" drop
\trule family=\"ipv4\" source address=\"198.51.100.7\" port port=\"8080\" protocol=\"tcp\" accept
";
        let all = parse_firewalld_list_all(text);
        assert_eq!(all.zone, "public");
        assert!(all.active);
        assert_eq!(all.target, "default");
        assert_eq!(all.services, "ssh dhcpv6-client");
        assert_eq!(all.ports, "80/tcp 443/tcp");
        assert_eq!(all.rich_rules.len(), 2);
        let rules = parse_firewalld(&all.ports, &all.services, &all.rich_rules.join("\n"));
        assert_eq!(rules.len(), 6);
        assert_eq!(rules[5].from, "198.51.100.7");

        // A zone without the `(active)` marker is reported inactive.
        let inactive = parse_firewalld_list_all("public\n  target: default\n  ports:\n");
        assert_eq!(inactive.zone, "public");
        assert!(!inactive.active);
        assert!(inactive.ports.is_empty());
        assert!(inactive.rich_rules.is_empty());
    }

    #[test]
    fn rule_targets_are_validated() {
        assert!(valid_rule_target("22", "tcp"));
        assert!(valid_rule_target("80,443", "tcp"));
        assert!(valid_rule_target("9000:9010", "udp"));
        assert!(valid_rule_target("9000-9010", "tcp"));
        assert!(valid_rule_target("80,443,9000-9010", "tcp"));
        assert!(!valid_rule_target("9010-9000", "tcp"));
        assert_eq!(normalize_ufw_ports("9000-9010,80"), "9000:9010,80");
        assert_eq!(
            firewalld_port_specs("9000:9010,80", "tcp"),
            vec!["9000-9010/tcp".to_string(), "80/tcp".to_string()]
        );
        assert!(!valid_rule_target("0", "tcp"));
        assert!(!valid_rule_target("70000", "tcp"));
        assert!(!valid_rule_target("9010:9000", "tcp"));
        assert!(!valid_rule_target("22", "icmp"));
        assert!(!valid_rule_target("22 -j ACCEPT", "tcp"));
        assert!(!valid_rule_target("", "tcp"));
    }

    #[test]
    fn stale_rule_numbers_are_detected() {
        let stale = parse_numbered(STATUS).remove(0);
        // Same listing: the rule is found.
        assert!(find_same_rule(&parse_numbered(STATUS), &stale).is_some());
        // A rule inserted above shifts every number: #1 is now something else.
        let shifted = parse_numbered(
            "[ 1] 8080/tcp                   ALLOW IN    Anywhere\n[ 2] 22/tcp                     ALLOW IN    Anywhere\n",
        );
        assert!(find_same_rule(&shifted, &stale).is_none());
        // Same number but the content changed.
        let changed = parse_numbered("[ 1] 22/tcp                     ALLOW IN    10.0.0.0/8\n");
        assert!(find_same_rule(&changed, &stale).is_none());
    }

    #[test]
    fn ssh_rule_delete_is_refused() {
        let rows = parse_numbered(STATUS);
        let err = guard_delete(&rows[0], "22", None).unwrap_err().to_string();
        assert!(err.contains("SSH allow rule"), "{err}");
    }

    #[test]
    fn ssh_rules_match_port_ranges_and_lists() {
        let rule = |to: &str| Rule {
            num: 1,
            to: to.into(),
            action: "ALLOW IN".into(),
            from: "Anywhere".into(),
            kind: RuleKind::Ufw,
        };
        assert!(is_ssh_rule(&rule("20:30/tcp"), "22"));
        assert!(is_ssh_rule(&rule("20-30/tcp"), "22"));
        assert!(is_ssh_rule(&rule("80,22,443/tcp"), "22"));
        assert!(!is_ssh_rule(&rule("80:90/tcp"), "22"));
        assert!(!is_ssh_rule(&rule("20:30/udp"), "22"));
        assert!(port_spec_covers_port("20:30/tcp", 22));
        assert!(port_spec_covers_port("20-30/tcp", 22));
        assert!(!port_spec_covers_port("80:90/tcp", 22));
    }

    #[test]
    fn active_ssh_service_removal_requires_a_remaining_allow() {
        let covering = Rule {
            num: 1,
            to: "20:30/tcp".into(),
            action: "ALLOW IN".into(),
            from: "Anywhere".into(),
            kind: RuleKind::Ufw,
        };
        let err = guard_service_removals(
            &["ssh"],
            "22",
            true,
            Some("203.0.113.10"),
            std::slice::from_ref(&covering),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("active SSH session"), "{err}");
        assert!(guard_service_removals(
            &["ssh"],
            "22",
            false,
            None,
            std::slice::from_ref(&covering),
        )
        .is_ok());

        let client_allow = Rule {
            num: 2,
            to: "22/tcp".into(),
            action: "ALLOW IN".into(),
            from: "203.0.113.10".into(),
            kind: RuleKind::Ufw,
        };
        assert!(guard_service_removals(
            &["ssh"],
            "22",
            true,
            Some("203.0.113.10"),
            &[covering, client_allow],
        )
        .is_ok());
    }

    #[test]
    fn blanket_and_loopback_rules_are_refused() {
        let rows = parse_numbered(STATUS);
        // A specific non-SSH port rule may be deleted even from Anywhere.
        assert!(guard_delete(&rows[1], "2222", None).is_ok());
        let blanket = Rule {
            num: 20,
            to: "Anywhere".into(),
            action: "ALLOW IN".into(),
            from: "Anywhere".into(),
            kind: RuleKind::Ufw,
        };
        assert!(guard_delete(&blanket, "2222", None).is_err());
        let ssh_service = Rule {
            num: 21,
            to: "ssh (service)".into(),
            action: "ALLOW (firewalld)".into(),
            from: "anywhere".into(),
            kind: RuleKind::FirewalldService("ssh".into()),
        };
        assert!(guard_delete(&ssh_service, "22", None).is_err());
        let loopback = Rule {
            num: 9,
            to: "8080/tcp".into(),
            action: "DENY IN".into(),
            from: "127.0.0.1".into(),
            kind: RuleKind::Ufw,
        };
        assert!(guard_delete(&loopback, "22", None).is_err());
        let client = Rule {
            num: 10,
            to: "9000/tcp".into(),
            action: "DENY IN".into(),
            from: "192.0.2.10".into(),
            kind: RuleKind::Ufw,
        };
        assert!(guard_delete(&client, "22", Some("192.0.2.10")).is_err());
        // A normal, non-blanket rule for another port is deletable.
        let ok = Rule {
            num: 11,
            to: "8443/tcp".into(),
            action: "ALLOW IN".into(),
            from: "203.0.113.5".into(),
            kind: RuleKind::Ufw,
        };
        assert!(guard_delete(&ok, "22", None).is_ok());
    }

    #[test]
    fn ban_guard_protects_loopback_and_client() {
        assert!(guard_ban("127.0.0.1", None).is_err());
        assert!(guard_ban("::1", None).is_err());
        assert!(guard_ban("192.0.2.10", Some("192.0.2.10")).is_err());
        assert!(guard_ban("not-an-ip", None).is_err());
        assert!(guard_ban("198.51.100.7", Some("192.0.2.10")).is_ok());
    }

    #[test]
    fn mapped_ipv6_forms_still_hit_the_guards() {
        // `ss` can report the SSH client as ::ffff:192.0.2.10 while
        // $SSH_CLIENT says 192.0.2.10; both must be recognised as the same.
        assert!(guard_ban("::ffff:192.0.2.10", Some("192.0.2.10")).is_err());
        assert!(guard_ban("192.0.2.10", Some("::ffff:192.0.2.10")).is_err());
        assert!(guard_ban("::ffff:127.0.0.1", None).is_err());
        let rule = Rule {
            num: 12,
            to: "9000/tcp".into(),
            action: "ALLOW IN".into(),
            from: "::ffff:192.0.2.10".into(),
            kind: RuleKind::Ufw,
        };
        assert!(guard_delete(&rule, "22", Some("192.0.2.10")).is_err());
    }

    #[test]
    fn rule_spec_parses_actions_sources_and_rejects_injection() {
        let allow = parse_rule_spec("443/tcp").unwrap();
        assert_eq!(allow.action, FwAction::Allow);
        assert_eq!(allow.port, "443");
        assert_eq!(allow.proto, "tcp");
        assert!(allow.from.is_none());
        let allow = parse_rule_spec("443").unwrap();
        assert_eq!(allow.proto, "tcp");
        let src = parse_rule_spec("5432/tcp from 10.0.0.0/24").unwrap();
        assert_eq!(src.from.as_deref(), Some("10.0.0.0/24"));
        let limit = parse_rule_spec("limit 22/tcp").unwrap();
        assert_eq!(limit.action, FwAction::Limit);
        let deny = parse_rule_spec("deny 8080/tcp").unwrap();
        assert_eq!(deny.action, FwAction::Deny);
        let range = parse_rule_spec("9000:9010/udp from 2001:db8::/64").unwrap();
        assert_eq!(range.port, "9000:9010");
        assert_eq!(range.proto, "udp");
        assert!(parse_rule_spec("").is_err());
        assert!(parse_rule_spec("99999/tcp").is_err());
        assert!(parse_rule_spec("22/sctp").is_err());
        assert!(parse_rule_spec("22/tcp from not-an-ip").is_err());
        assert!(parse_rule_spec("22/tcp from 10.0.0.0/33").is_err());
        assert!(parse_rule_spec("22/tcp; rm -rf /").is_err());
        assert!(parse_rule_spec("22/tcp from 10.0.0.1 extra").is_err());
        assert!(valid_ip_or_cidr("10.0.0.5"));
        assert!(valid_ip_or_cidr("10.0.0.0/8"));
        assert!(valid_ip_or_cidr("2001:db8::1"));
        assert!(!valid_ip_or_cidr("10.0.0.0/33"));
    }

    #[test]
    fn enabling_ufw_always_pre_allows_the_ssh_port() {
        let plan = enable_ufw_commands("2222");
        assert_eq!(plan.len(), 2);
        assert_eq!(
            plan[0],
            vec!["ufw".to_string(), "allow".into(), "2222/tcp".into()]
        );
        assert!(plan[1].contains(&"--force".to_string()));
        assert!(plan[1].contains(&"enable".to_string()));
        let mut ctx = Ctx::new(crate::config::Settings::default(), false, true, false);
        assert!(set_default_incoming(&mut ctx, "allow").is_err());
        assert!(unban_ip(&mut ctx, "not-an-ip").is_err());
    }

    #[test]
    fn firewalld_ban_rules_are_family_aware() {
        assert_eq!(
            firewalld_ban_rule("203.0.113.9").unwrap(),
            "rule family=\"ipv4\" source address=\"203.0.113.9\" drop"
        );
        assert_eq!(
            firewalld_ban_rule("2001:db8::1").unwrap(),
            "rule family=\"ipv6\" source address=\"2001:db8::1\" drop"
        );
        assert!(firewalld_ban_rule("not-an-ip").is_err());
    }

    #[test]
    fn backend_selection_prefers_active_then_platform_preference() {
        // An active firewalld beats an installed but inactive ufw, even on Debian.
        assert_eq!(select_backend(true, false, true, true, true), "firewalld");
        // An active ufw beats an installed but inactive firewalld, even on RHEL.
        assert_eq!(select_backend(true, true, true, false, false), "ufw");
        // Both active: the platform preference breaks the tie.
        assert_eq!(select_backend(true, true, true, true, true), "ufw");
        assert_eq!(select_backend(true, true, true, true, false), "firewalld");
        // Neither active: preference, then whichever frontend is present.
        assert_eq!(select_backend(true, false, true, false, true), "ufw");
        assert_eq!(select_backend(true, false, true, false, false), "firewalld");
        assert_eq!(select_backend(false, false, true, false, true), "firewalld");
        assert_eq!(select_backend(true, false, false, false, false), "ufw");
        assert_eq!(select_backend(false, false, false, false, true), "none");
        // Active flags never count when the binary is absent.
        assert_eq!(select_backend(false, true, false, false, true), "none");
        assert_eq!(select_backend(false, false, false, true, false), "none");
    }

    #[test]
    fn firewalld_block_port_adds_ipv4_and_ipv6_rich_rules() {
        let argv = firewalld_block_port_args(8080, "tcp");
        assert_eq!(argv.len(), 4);
        assert_eq!(argv[0], "firewall-cmd");
        assert_eq!(argv[1], "--permanent");
        assert!(argv[2].starts_with("--add-rich-rule="));
        assert!(argv[2].contains("family=\"ipv4\""), "{}", argv[2]);
        assert!(argv[2].contains("port=\"8080\""), "{}", argv[2]);
        assert!(argv[2].contains("protocol=\"tcp\""), "{}", argv[2]);
        assert!(argv[2].ends_with("drop"), "{}", argv[2]);
        assert!(argv[3].contains("family=\"ipv6\""), "{}", argv[3]);
        assert!(argv[3].contains("port=\"8080\""), "{}", argv[3]);
        assert!(argv[3].contains("protocol=\"tcp\""), "{}", argv[3]);
        assert!(argv[3].ends_with("drop"), "{}", argv[3]);
    }

    #[test]
    fn ping_sysctl_persists_and_applies_both_families() {
        assert_eq!(
            ping_disabled_sysctl_content(),
            "net.ipv4.icmp_echo_ignore_all=1\nnet.ipv6.icmp.echo_ignore_all=1\n"
        );
        let mut ctx = Ctx::new(crate::config::Settings::default(), false, true, false);
        set_ping_disabled(&mut ctx, true).expect("dry-run ping disable should succeed");
        let log =
            std::fs::read_to_string(ctx.log_file_path().expect("dry-run context has a log file"))
                .unwrap_or_default();
        assert!(
            log.contains("[dry-run] would write /etc/sysctl.d/99-temper-icmp.conf"),
            "{log}"
        );
        assert!(
            log.contains("sysctl -w net.ipv4.icmp_echo_ignore_all=1"),
            "{log}"
        );
        assert!(
            log.contains("sysctl -w net.ipv6.icmp.echo_ignore_all=1"),
            "{log}"
        );
    }

    #[test]
    fn service_catalog_lookup_and_validation() {
        let http = lookup_service("http").expect("http service");
        assert_eq!(http.name, "http");
        assert_eq!(http.ufw_ports, &["80/tcp"]);
        assert_eq!(lookup_service(" HTTPS ").expect("https").name, "https");
        assert_eq!(
            lookup_service("wireguard").expect("wireguard").ufw_ports,
            &["51820/udp"]
        );
        assert!(lookup_service("no-such-service").is_none());
        for name in [
            "http",
            "https",
            "ssh",
            "dns",
            "smtp",
            "smtps",
            "submission",
            "imap",
            "imaps",
            "mysql",
            "postgresql",
            "redis",
            "wireguard",
            "cockpit",
            "ntp",
            "ftp",
            "rsyncd",
        ] {
            assert!(SERVICES.iter().any(|s| s.name == name), "missing {name}");
        }
        assert!(is_valid_service_name("http"));
        assert!(is_valid_service_name("my-service_2"));
        assert!(!is_valid_service_name(""));
        assert!(!is_valid_service_name("-bad"));
        assert!(!is_valid_service_name("bad name"));
        assert!(!is_valid_service_name("bad/name"));
        assert!(!is_valid_service_name("bad:name"));
        assert!(!is_valid_service_name(&"a".repeat(70)));
        assert!(!is_valid_service_name("99999"));
        assert!(!is_valid_service_name("0"));
        assert!(!is_valid_service_name("9000-8000"));
    }

    #[test]
    fn firewalld_remove_args_for_service_handles_service_and_port_rules() {
        let svc_rule = Rule {
            num: 1,
            to: "http (service)".into(),
            action: "ALLOW (firewalld)".into(),
            from: "anywhere".into(),
            kind: RuleKind::FirewalldService("http".into()),
        };
        assert_eq!(
            firewalld_remove_args_for_service("http", std::slice::from_ref(&svc_rule)),
            vec!["--remove-service=http".to_string()]
        );

        let port_rule = Rule {
            num: 2,
            to: "80/tcp".into(),
            action: "ALLOW (firewalld)".into(),
            from: "anywhere".into(),
            kind: RuleKind::FirewalldPort("80/tcp".into()),
        };
        assert_eq!(
            firewalld_remove_args_for_service("http", std::slice::from_ref(&port_rule)),
            vec!["--remove-port=80/tcp".to_string()]
        );

        // Both a service rule and the backing port rule must be removed so
        // unchecking the service actually closes the port.
        assert_eq!(
            firewalld_remove_args_for_service("http", &[svc_rule, port_rule]),
            vec![
                "--remove-service=http".to_string(),
                "--remove-port=80/tcp".to_string()
            ]
        );

        // Unknown services without a matching rule still remove the service.
        assert_eq!(
            firewalld_remove_args_for_service("custom", &[]),
            vec!["--remove-service=custom".to_string()]
        );
    }

    #[test]
    fn firewalld_service_batch_commands_never_mix_action_flags() {
        let svc_rule = Rule {
            num: 1,
            to: "http (service)".into(),
            action: "ALLOW (firewalld)".into(),
            from: "anywhere".into(),
            kind: RuleKind::FirewalldService("http".into()),
        };
        let port_rule = Rule {
            num: 2,
            to: "80/tcp".into(),
            action: "ALLOW (firewalld)".into(),
            from: "anywhere".into(),
            kind: RuleKind::FirewalldPort("80/tcp".into()),
        };
        let commands =
            firewalld_service_batch_commands(&["https", "dns"], &["http"], &[svc_rule, port_rule]);
        assert_eq!(
            commands,
            vec![
                vec![
                    "firewall-cmd".to_string(),
                    "--permanent".to_string(),
                    "--remove-service=http".to_string()
                ],
                vec![
                    "firewall-cmd".to_string(),
                    "--permanent".to_string(),
                    "--remove-port=80/tcp".to_string()
                ],
                vec![
                    "firewall-cmd".to_string(),
                    "--permanent".to_string(),
                    "--add-service=https".to_string(),
                    "--add-service=dns".to_string()
                ],
                vec!["firewall-cmd".to_string(), "--reload".to_string()],
            ]
        );
        assert_eq!(commands.len(), 4);
        // Each permanent command carries exactly one action kind.
        for cmd in commands.iter().take(3) {
            let removes_service = cmd.iter().any(|a| a.starts_with("--remove-service="));
            let removes_port = cmd.iter().any(|a| a.starts_with("--remove-port="));
            let adds_service = cmd.iter().any(|a| a.starts_with("--add-service="));
            let kinds = [removes_service, removes_port, adds_service]
                .iter()
                .filter(|k| **k)
                .count();
            assert_eq!(kinds, 1, "mixed action flags in {cmd:?}");
        }
        // An empty batch produces no commands at all.
        assert!(firewalld_service_batch_commands(&[], &[], &[]).is_empty());
    }

    #[test]
    fn active_services_detects_firewalld_and_ufw_rules() {
        let fw_rules = parse_firewalld(
            "80/tcp 9000/tcp",
            "ssh postgresql",
            "rule family=\"ipv4\" source address=\"203.0.113.9\" drop",
        );
        let active = active_services(&fw_rules);
        assert!(active.contains("http"));
        assert!(active.contains("ssh"));
        assert!(active.contains("postgresql"));
        assert!(!active.contains("https"));
        assert!(!active.contains("dns"));

        let ufw_rules = parse_numbered(
            "[ 1] 443/tcp                   ALLOW IN    Anywhere\n[ 2] 53/udp                    ALLOW IN    Anywhere\n[ 3] 8080/tcp                  DENY IN     Anywhere\n[ 4] 3306/tcp                  ALLOW IN    203.0.113.5\n",
        );
        let active = active_services(&ufw_rules);
        assert!(active.contains("https"));
        assert!(active.contains("dns"));
        // Source-restricted rules (mysql only allowed from 203.0.113.5) are not
        // globally active.
        assert!(!active.contains("mysql"));
        assert!(!active.contains("http"));
        assert!(!active.contains("wireguard"));

        let prefixed = Rule {
            num: 1,
            to: "service:redis".into(),
            action: "ALLOW (firewalld)".into(),
            from: "anywhere".into(),
            kind: RuleKind::FirewalldService("redis".into()),
        };
        assert!(rule_matches_service(
            &prefixed,
            lookup_service("redis").unwrap()
        ));
        let named = Rule {
            num: 2,
            to: "cockpit".into(),
            action: "ALLOW (firewalld)".into(),
            from: "anywhere".into(),
            kind: RuleKind::FirewalldPort("cockpit".into()),
        };
        assert!(rule_matches_service(
            &named,
            lookup_service("cockpit").unwrap()
        ));
        // Deny rules never mark a service active.
        let denied = Rule {
            num: 3,
            to: "80/tcp".into(),
            action: "DENY IN".into(),
            from: "Anywhere".into(),
            kind: RuleKind::Ufw,
        };
        assert!(!rule_matches_service(
            &denied,
            lookup_service("http").unwrap()
        ));
    }

    #[test]
    fn rule_spec_and_add_rule_accept_and_validate_named_services() {
        let http = parse_rule_spec("http").unwrap();
        assert_eq!(http.action, FwAction::Allow);
        assert_eq!(http.service.as_deref(), Some("http"));
        let deny = parse_rule_spec("deny dns").unwrap();
        assert_eq!(deny.action, FwAction::Deny);
        assert_eq!(deny.service.as_deref(), Some("dns"));
        let src = parse_rule_spec("postgresql from 10.0.0.0/24").unwrap();
        assert_eq!(src.service.as_deref(), Some("postgresql"));
        assert_eq!(src.from.as_deref(), Some("10.0.0.0/24"));
        let port = parse_rule_spec("443/tcp").unwrap();
        assert!(port.service.is_none());
        assert!(parse_rule_spec("bad/name").is_err());

        let mut ctx = Ctx::new(crate::config::Settings::default(), false, true, false);
        let err = add_rule(&mut ctx, "bad name!", "tcp", None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid firewall port"), "{err}");
        // A named service validates the source before touching any backend.
        let err = add_rule(&mut ctx, "http", "tcp", Some("not-an-ip"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a valid source address"), "{err}");
        // A source-restricted rule with an unknown service is refused.
        let err = add_rule(&mut ctx, "unknown-svc", "tcp", Some("203.0.113.5"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown firewall service"), "{err}");
    }
}
