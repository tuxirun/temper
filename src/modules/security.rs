// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::config::{is_truthy, Settings};
use crate::sys::cmd::have;
use crate::sys::pkg::{pkg_is_installed, pm_install, pm_refresh_once};
use crate::sys::{current_ssh_client_ip, valid_firewall_port, valid_port, Ctx};
use anyhow::Result;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

pub fn firewall_parse_ports(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let normalized = raw.replace(',', " ");
    for item in normalized.split_whitespace() {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if !valid_firewall_port(item) {
            if crate::firewall::is_valid_service_name(item) {
                out.push(item.to_string());
                continue;
            }
            return Err(anyhow::anyhow!(
                "Invalid firewall port or service '{}' (expected e.g. 80/tcp, 443/udp, 8080, 9000:9010/tcp or http)",
                item
            ));
        }
        let portpart = item.split_once('/').map(|(p, _)| p).unwrap_or(item);
        if let Some((start, end)) = portpart.split_once(':') {
            if !valid_port(start)
                || !valid_port(end)
                || start.parse::<u32>().unwrap_or(0) > end.parse::<u32>().unwrap_or(0)
            {
                return Err(anyhow::anyhow!("Invalid firewall port range '{}'", item));
            }
        } else if !valid_port(portpart) {
            return Err(anyhow::anyhow!("Invalid firewall port '{}'", item));
        }
        out.push(item.to_string());
    }
    Ok(out)
}

/// Expand catalog service names to their UFW port specs; numeric ports and
/// unknown service names pass through unchanged.
fn firewall_ufw_entries(ports: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for p in ports {
        if valid_firewall_port(p) {
            if !out.contains(p) {
                out.push(p.clone());
            }
            continue;
        }
        if let Some(svc) = crate::firewall::lookup_service(p) {
            for &entry in svc.ufw_ports {
                let entry = entry.to_string();
                if !out.contains(&entry) {
                    out.push(entry);
                }
            }
        } else if !out.contains(p) {
            out.push(p.clone());
        }
    }
    out
}

fn summary_state(v: &str) -> &'static str {
    if is_truthy(v) {
        "ON"
    } else {
        "OFF"
    }
}

fn firewall_install_tool(ctx: &mut Ctx, pkg: &str) -> Result<()> {
    if pkg_is_installed(ctx, pkg) {
        return Ok(());
    }
    pm_refresh_once(ctx)?;
    if pm_install(ctx, &[pkg.to_string()]).is_err() {
        ctx.log
            .error(&format!("Could not install firewall package: {}", pkg));
        return Err(anyhow::anyhow!("firewall install failed"));
    }
    Ok(())
}

/// Normalize `TEMPER_FIREWALL_DEFAULT_INCOMING`: empty maps to `deny`.
pub fn normalize_firewall_default_incoming(value: &str) -> Result<String> {
    let v = value.trim().to_ascii_lowercase();
    let v = if v.is_empty() { "deny".to_string() } else { v };
    if matches!(v.as_str(), "deny" | "reject") {
        Ok(v)
    } else {
        Err(anyhow::anyhow!(
            "TEMPER_FIREWALL_DEFAULT_INCOMING must be deny or reject"
        ))
    }
}

/// Normalize `TEMPER_MAC_MODE`: empty maps to `keep`.
pub fn normalize_mac_mode(value: &str) -> Result<String> {
    let v = value.trim().to_ascii_lowercase();
    match v.as_str() {
        "" | "keep" => Ok("keep".to_string()),
        "enforcing" | "permissive" => Ok(v),
        _ => Err(anyhow::anyhow!(
            "TEMPER_MAC_MODE must be keep, enforcing or permissive"
        )),
    }
}

fn firewall_configure_ufw(ctx: &mut Ctx, ports: &[String], incoming: &str) -> Result<()> {
    ctx.run_cmd(
        &format!("Set UFW default policy: {} incoming", incoming),
        &["ufw", "default", incoming, "incoming"],
    )?;
    ctx.run_cmd(
        "Set UFW default policy: allow outgoing",
        &["ufw", "default", "allow", "outgoing"],
    )?;
    let ssh_allow = format!("{}/tcp", ctx.ssh_port_effective);
    ctx.run_cmd(
        &format!("Allow SSH port {} in UFW", ssh_allow),
        &["ufw", "allow", &ssh_allow],
    )?;
    let entries = firewall_ufw_entries(ports);
    for p in &entries {
        ctx.run_cmd(&format!("Allow {} in UFW", p), &["ufw", "allow", p])?;
    }
    ctx.run_cmd("Enable UFW firewall", &["ufw", "--force", "enable"])?;
    ctx.log.ok(&format!(
        "UFW enabled (SSH {}/tcp allowed; extra ports: {})",
        ctx.ssh_port_effective,
        if entries.is_empty() {
            "none".to_string()
        } else {
            entries.join(" ")
        }
    ));
    Ok(())
}

/// firewalld expects `start-end` ranges and an explicit `/proto` suffix.
pub fn normalize_firewalld_port(spec: &str) -> String {
    let spec = spec.trim();
    if let Some((ports, proto)) = spec.split_once('/') {
        format!("{}/{}", ports.replace(':', "-"), proto)
    } else {
        format!("{}/tcp", spec.replace(':', "-"))
    }
}

fn firewall_configure_firewalld(ctx: &mut Ctx, ports: &[String]) -> Result<()> {
    if !ctx.is_systemd() {
        ctx.log
            .warn("systemd is not running (container/chroot); firewalld configuration skipped");
        return Ok(());
    }
    ctx.run_cmd(
        "Enable and start firewalld",
        &["systemctl", "enable", "--now", "firewalld"],
    )?;
    let zone = Command::new("firewall-cmd")
        .arg("--get-default-zone")
        .stderr(Stdio::null())
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|z| !z.is_empty())
        .unwrap_or_else(|| "public".into());
    let ssh_port = format!("{}/tcp", ctx.ssh_port_effective);

    ctx.run_cmd(
        &format!("Allow SSH port {} in firewalld (runtime)", ssh_port),
        &[
            "firewall-cmd",
            &format!("--zone={}", zone),
            &format!("--add-port={}", ssh_port),
        ],
    )?;
    ctx.run_cmd(
        &format!(
            "Set firewalld zone {} target to default (deny incoming unless allowed)",
            zone
        ),
        &[
            "firewall-cmd",
            "--permanent",
            &format!("--zone={}", zone),
            "--set-target=default",
        ],
    )?;
    for svc in ["ssh", "cockpit"] {
        let _ = Command::new("firewall-cmd")
            .args([
                "--permanent",
                &format!("--zone={}", zone),
                &format!("--remove-service={}", svc),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    ctx.run_cmd(
        &format!("Allow SSH port {} in firewalld (permanent)", ssh_port),
        &[
            "firewall-cmd",
            "--permanent",
            &format!("--zone={}", zone),
            &format!("--add-port={}", ssh_port),
        ],
    )?;
    for p in ports {
        if valid_firewall_port(p) {
            let normalized = normalize_firewalld_port(p);
            ctx.run_cmd(
                &format!("Allow {} in firewalld", normalized),
                &[
                    "firewall-cmd",
                    "--permanent",
                    &format!("--zone={}", zone),
                    &format!("--add-port={}", normalized),
                ],
            )?;
        } else {
            let name = p.to_ascii_lowercase();
            ctx.run_cmd(
                &format!("Allow service {} in firewalld", name),
                &[
                    "firewall-cmd",
                    "--permanent",
                    &format!("--zone={}", zone),
                    &format!("--add-service={}", name),
                ],
            )?;
        }
    }
    ctx.run_cmd("Reload firewalld", &["firewall-cmd", "--reload"])?;
    ctx.log.ok(&format!(
        "firewalld enabled (zone {}; SSH {}/tcp allowed; extra ports/services: {})",
        zone,
        ctx.ssh_port_effective,
        if ports.is_empty() {
            "none".to_string()
        } else {
            ports.join(" ")
        }
    ));
    Ok(())
}

fn firewall_apply_ping(ctx: &mut Ctx) -> Result<()> {
    if is_truthy(&ctx.settings.firewall_disable_ping) {
        crate::firewall::set_ping_disabled(ctx, true)?;
    } else if crate::firewall::ping_disabled() {
        crate::firewall::set_ping_disabled(ctx, false)?;
    }
    Ok(())
}

fn firewall_configure(ctx: &mut Ctx) -> Result<()> {
    if !is_truthy(&ctx.settings.firewall) {
        ctx.log
            .info("Firewall configuration disabled (TEMPER_FIREWALL=0)");
        return Ok(());
    }
    let ports = match firewall_parse_ports(&ctx.settings.firewall_ports) {
        Ok(p) => p,
        Err(e) => {
            ctx.log.error(&e.to_string());
            return Err(e);
        }
    };
    let policy = match normalize_firewall_default_incoming(&ctx.settings.firewall_default_incoming)
    {
        Ok(p) => p,
        Err(e) => {
            ctx.log.error(&e.to_string());
            return Err(e);
        }
    };
    let detected = crate::firewall::backend();
    let use_ufw = match detected {
        "ufw" => true,
        "firewalld" => false,
        _ => ctx.env.os_family == "debian",
    };
    let tool = if use_ufw { "ufw" } else { "firewalld" };
    if ctx.dry_run {
        ctx.log.info(&format!(
            "[dry-run] would install/configure {}: default {} incoming, allow outgoing, allow SSH {}/tcp + extra ports/services ({}), then enable",
            tool,
            policy,
            ctx.ssh_port_effective,
            if ports.is_empty() {
                "none".to_string()
            } else {
                ports.join(" ")
            }
        ));
        firewall_apply_ping(ctx)?;
        return Ok(());
    }
    let was_active = if use_ufw {
        Command::new("ufw")
            .arg("status")
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .map(|l| l.starts_with("Status: active"))
                    .unwrap_or(false)
            })
            .unwrap_or(false)
    } else {
        Command::new("firewall-cmd")
            .arg("--state")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    firewall_install_tool(ctx, tool)?;
    if use_ufw {
        firewall_configure_ufw(ctx, &ports, &policy)?;
    } else {
        firewall_configure_firewalld(ctx, &ports)?;
    }
    crate::firewall::set_default_incoming(ctx, &policy)?;
    firewall_apply_ping(ctx)?;
    ctx.record_meta("firewall_backend", tool);
    if !was_active {
        ctx.record_meta("firewall_enabled_by_temper", "1");
    }
    Ok(())
}

const DOCKER_GUARD_SCRIPT: &str = r#"#!/bin/sh
# Managed by temper - restrict unsolicited inbound traffic to Docker published ports.
# Rebuilds the DOCKER-USER chain; containers keep outbound and inter-container access.
set -eu
if ! command -v iptables >/dev/null 2>&1; then
  echo "temper-docker-firewall: iptables not found" >&2
  exit 1
fi
iptables -w -N DOCKER-USER 2>/dev/null || true
iptables -w -F DOCKER-USER
iptables -w -A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
iptables -w -A DOCKER-USER -i lo -j RETURN
iptables -w -A DOCKER-USER -i docker0 -j RETURN
iptables -w -A DOCKER-USER -i br-+ -j RETURN
iptables -w -A DOCKER-USER -j DROP
"#;

const DOCKER_GUARD_UNIT: &str = r#"# Managed by temper - DOCKER-USER inbound protection
[Unit]
Description=temper DOCKER-USER inbound protection for published container ports
After=docker.service
Requires=docker.service
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/temper-docker-firewall.sh

[Install]
WantedBy=multi-user.target
"#;

fn docker_guard_applicable(
    docker_installed: bool,
    unit_present: bool,
    runtime: &str,
    docker_is_shim: bool,
) -> bool {
    if docker_is_shim {
        return false;
    }
    docker_installed || unit_present || runtime.eq_ignore_ascii_case("docker")
}

fn firewall_configure_docker_protection(ctx: &mut Ctx) -> Result<()> {
    if !is_truthy(&ctx.settings.firewall_docker_protect) {
        return Ok(());
    }
    let docker_is_shim = crate::containers::docker_is_podman_shim();
    firewall_configure_docker_protection_with(ctx, docker_is_shim)
}

fn firewall_configure_docker_protection_with(ctx: &mut Ctx, docker_is_shim: bool) -> Result<()> {
    if !is_truthy(&ctx.settings.firewall_docker_protect) {
        return Ok(());
    }
    let docker_installed = crate::sys::cmd::have("docker");
    let unit_present = Path::new("/etc/systemd/system/docker.service").exists()
        || Path::new("/usr/lib/systemd/system/docker.service").exists();
    if !docker_guard_applicable(
        docker_installed,
        unit_present,
        &ctx.settings.container_runtime,
        docker_is_shim,
    ) {
        ctx.log
            .info("Docker not detected; skipping DOCKER-USER protection");
        return Ok(());
    }
    let script = "/usr/local/sbin/temper-docker-firewall.sh";
    let unit = "/etc/systemd/system/temper-docker-firewall.service";
    ctx.write_config_file(script, 0o755, DOCKER_GUARD_SCRIPT);
    ctx.write_config_file(unit, 0o644, DOCKER_GUARD_UNIT);

    if ctx.dry_run {
        ctx.log.info(
            "[dry-run] would enable temper-docker-firewall.service (DOCKER-USER guard applied once Docker is running)",
        );
        return Ok(());
    }
    if !ctx.is_systemd() {
        ctx.log
            .warn("systemd is not running; DOCKER-USER guard unit written but not enabled");
        return Ok(());
    }
    ctx.run_cmd(
        "Reload systemd manager configuration",
        &["systemctl", "daemon-reload"],
    )?;
    let docker_unit = Command::new("systemctl")
        .args(["list-unit-files", "--no-legend", "docker.service"])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| l.starts_with("docker.service"))
        })
        .unwrap_or(false);
    if docker_unit {
        ctx.run_cmd(
            "Enable temper-docker-firewall.service",
            &["systemctl", "enable", "temper-docker-firewall.service"],
        )?;
        if ctx.service_active("docker.service") {
            if ctx
                .run_cmd(
                    "Start temper-docker-firewall.service",
                    &["systemctl", "start", "temper-docker-firewall.service"],
                )
                .is_err()
            {
                ctx.log
                    .warn("DOCKER-USER guard could not start yet; it will start after Docker");
            }
        } else {
            ctx.log.info(
                "Docker is installed but not running; DOCKER-USER guard will start with Docker",
            );
        }
    } else {
        ctx.log.info(
            "Docker CE is not installed yet; temper-docker-firewall.service will be enabled after Docker installation",
        );
    }
    Ok(())
}

fn mac_configure(ctx: &mut Ctx) -> Result<()> {
    let mode = match normalize_mac_mode(&ctx.settings.mac_mode) {
        Ok(m) => m,
        Err(e) => {
            ctx.log.error(&e.to_string());
            return Err(e);
        }
    };
    if mode == "keep" {
        ctx.log.info("MAC mode unchanged (TEMPER_MAC_MODE=keep)");
        return Ok(());
    }
    match crate::mac::detect_mac_kind() {
        crate::mac::MacKind::SeLinux => {
            crate::mac::set_selinux_boot_mode(ctx, &mode)?;
            let status = crate::mac::collect_selinux_status();
            if status.live_mode == "Disabled" {
                ctx.log.info(
                    "SELinux is disabled at runtime; boot mode written and a reboot is required",
                );
            } else {
                crate::mac::set_selinux_runtime(ctx, mode == "enforcing")?;
            }
            ctx.log.ok(&format!(
                "SELinux mode configured: boot={}, runtime={}",
                mode,
                if status.live_mode == "Disabled" {
                    "unchanged (disabled)".to_string()
                } else if mode == "enforcing" {
                    "Enforcing".to_string()
                } else {
                    "Permissive".to_string()
                }
            ));
        }
        crate::mac::MacKind::AppArmor => {
            if mode == "enforcing" {
                if ctx.is_systemd() && systemd_unit_listed("apparmor.service") {
                    ctx.service_enable_now("apparmor.service")?;
                    ctx.log.ok("AppArmor service enabled and started");
                } else {
                    ctx.log
                        .info("AppArmor is not active on this host; no apparmor.service to enable");
                }
            } else {
                ctx.log.info(
                    "AppArmor uses per-profile modes; manage complain mode in SECURITY > AppArmor",
                );
            }
        }
        crate::mac::MacKind::None => {
            ctx.log
                .info("No SELinux or AppArmor LSM detected; skipping MAC mode configuration");
        }
    }
    Ok(())
}

fn fail2ban_install(ctx: &mut Ctx) -> Result<()> {
    let rhel = ctx.env.os_family == "rhel";
    let already_installed = if rhel {
        pkg_is_installed(ctx, "fail2ban-server") || pkg_is_installed(ctx, "fail2ban")
    } else {
        pkg_is_installed(ctx, "fail2ban")
    };
    if already_installed {
        return Ok(());
    }
    pm_refresh_once(ctx)?;
    if rhel {
        // Avoid the fail2ban meta package on RHEL-family systems: it pulls
        // fail2ban-sendmail and exim. Install the server and extension
        // packages explicitly, falling back to the meta package if needed.
        let suite: Vec<String> = ["fail2ban-server", "fail2ban-firewalld", "fail2ban-selinux"]
            .into_iter()
            .map(String::from)
            .collect();
        if pm_install(ctx, &suite).is_ok() {
            return Ok(());
        }
        if ctx.env.supports_epel() && is_truthy(&ctx.settings.epel_on_rhel) {
            ctx.log.info(
                "fail2ban is not in the base RedHat repositories; installing EPEL and retrying",
            );
            if pm_install(ctx, &["epel-release".to_string()]).is_ok()
                && pm_install(ctx, &suite).is_ok()
            {
                return Ok(());
            }
        }
        if pm_install(ctx, &["fail2ban".to_string()]).is_ok() {
            return Ok(());
        }
        return Err(anyhow::anyhow!("fail2ban install failed"));
    }
    if pm_install(ctx, &["fail2ban".to_string()]).is_ok() {
        return Ok(());
    }
    if ctx.env.supports_epel() && is_truthy(&ctx.settings.epel_on_rhel) {
        ctx.log
            .info("fail2ban is not in the base RedHat repositories; installing EPEL and retrying");
        if pm_install(ctx, &["epel-release".to_string()]).is_ok()
            && pm_install(ctx, &["fail2ban".to_string()]).is_ok()
        {
            return Ok(());
        }
    }
    Err(anyhow::anyhow!("fail2ban install failed"))
}

fn fail2ban_ensure_nftables(ctx: &mut Ctx) -> bool {
    if have("nft") || pkg_is_installed(ctx, "nftables") {
        return true;
    }
    let _ = pm_refresh_once(ctx);
    if pm_install(ctx, &["nftables".to_string()]).is_ok() {
        return true;
    }
    ctx.log
        .warn("Could not install nftables; fail2ban may fall back to iptables");
    false
}

pub fn fail2ban_effective_banaction(want: &str, dry_run: bool) -> Result<String> {
    let want = if want.is_empty() { "auto" } else { want };
    if want == "auto" {
        let nft_present = dry_run
            || have("nft")
            || Path::new("/usr/sbin/nft").exists()
            || Path::new("/usr/bin/nft").exists();
        return Ok(if nft_present {
            "nftables-multiport".into()
        } else {
            "iptables-multiport".into()
        });
    }
    if !want
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(anyhow::anyhow!("invalid banaction"));
    }
    Ok(want.to_string())
}

fn valid_ignoreip_entry(entry: &str) -> bool {
    let (base, prefix) = match entry.split_once('/') {
        Some((b, p)) => {
            if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                return false;
            }
            (b, Some(p))
        }
        None => (entry, None),
    };
    if let Some(prefix) = prefix {
        let max = if base.contains(':') { 128 } else { 32 };
        if prefix.parse::<u32>().map(|n| n > max).unwrap_or(true) {
            return false;
        }
    }
    if base.contains(':') {
        base.parse::<std::net::Ipv6Addr>().is_ok()
    } else if base.contains('.') {
        base.parse::<std::net::Ipv4Addr>().is_ok()
    } else {
        false
    }
}

pub fn fail2ban_build_ignoreip(settings: &Settings, client_ip: Option<&str>) -> String {
    let mut result = "127.0.0.1/8 ::1".to_string();
    let extra = settings.fail2ban_ignoreip.trim();
    let mode = settings.fail2ban_ignore_ssh_client.to_ascii_lowercase();
    let mut ip: Option<String> = None;
    let use_client = !matches!(mode.as_str(), "no" | "0" | "false" | "off");
    if use_client {
        if let Some(ipv) = client_ip {
            if !ipv.is_empty() {
                ip = Some(ipv.to_string());
            }
        }
    }
    if !extra.is_empty() {
        for p in extra.replace(',', " ").split_whitespace() {
            let p = p.trim();
            if p.is_empty() {
                continue;
            }
            if !valid_ignoreip_entry(p) {
                continue;
            }
            let padded = format!(" {} ", result);
            if !padded.contains(&format!(" {} ", p)) {
                result.push(' ');
                result.push_str(p);
            }
        }
    }
    if let Some(ip) = ip {
        let padded = format!(" {} ", result);
        if !padded.contains(&format!(" {} ", ip)) {
            result.push(' ');
            result.push_str(&ip);
        }
    }
    result
}

fn fail2ban_validate_settings(settings: &Settings) -> Result<()> {
    let valid_time = |v: &str| {
        !v.is_empty()
            && v.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
    };
    if !valid_time(&settings.fail2ban_bantime) {
        return Err(anyhow::anyhow!(
            "Invalid TEMPER_FAIL2BAN_BANTIME '{}'",
            settings.fail2ban_bantime
        ));
    }
    if !valid_time(&settings.fail2ban_findtime) {
        return Err(anyhow::anyhow!(
            "Invalid TEMPER_FAIL2BAN_FINDTIME '{}'",
            settings.fail2ban_findtime
        ));
    }
    if settings.fail2ban_maxretry.is_empty()
        || !settings
            .fail2ban_maxretry
            .chars()
            .all(|c| c.is_ascii_digit())
    {
        return Err(anyhow::anyhow!(
            "Invalid TEMPER_FAIL2BAN_MAXRETRY '{}'",
            settings.fail2ban_maxretry
        ));
    }
    if settings.fail2ban_backend.is_empty()
        || !settings
            .fail2ban_backend
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(anyhow::anyhow!(
            "Invalid TEMPER_FAIL2BAN_BACKEND '{}'",
            settings.fail2ban_backend
        ));
    }
    Ok(())
}

fn fail2ban_configure(ctx: &mut Ctx) -> Result<()> {
    if !is_truthy(&ctx.settings.fail2ban) {
        ctx.log
            .info("fail2ban configuration disabled (TEMPER_FAIL2BAN=0)");
        return Ok(());
    }
    if let Err(e) = fail2ban_validate_settings(&ctx.settings) {
        ctx.log.error(&e.to_string());
        return Err(e);
    }
    let s = ctx.settings.clone();
    let mut banaction = match fail2ban_effective_banaction(&s.fail2ban_banaction, ctx.dry_run) {
        Ok(b) => b,
        Err(_) => {
            ctx.log.error(&format!(
                "Invalid TEMPER_FAIL2BAN_BANACTION '{}'",
                s.fail2ban_banaction
            ));
            return Err(anyhow::anyhow!("invalid banaction"));
        }
    };

    if ctx.dry_run {
        let ignoreip = fail2ban_build_ignoreip(&s, current_ssh_client_ip().as_deref());
        ctx.log.info(&format!(
            "[dry-run] would install fail2ban (+nftables), write /etc/fail2ban/jail.d/99-temper.local (backend={}, banaction={}, port={}, ignoreip={}), validate with fail2ban-client -t and enable fail2ban",
            s.fail2ban_backend, banaction, ctx.ssh_port_effective, ignoreip
        ));
        return Ok(());
    }

    if fail2ban_install(ctx).is_err() {
        ctx.log
            .warn("Could not install fail2ban (on RHEL/Rocky/Alma, EPEL is required)");
        return Err(anyhow::anyhow!("fail2ban install failed"));
    }
    let _ = fail2ban_ensure_nftables(ctx);

    banaction = match fail2ban_effective_banaction(&s.fail2ban_banaction, ctx.dry_run) {
        Ok(b) => b,
        Err(_) => "iptables-multiport".into(),
    };
    let banaction_allports: String = if banaction.starts_with("iptables") {
        "iptables-allports".to_string()
    } else {
        "nftables-allports".to_string()
    };

    let ignoreip = fail2ban_build_ignoreip(&s, current_ssh_client_ip().as_deref());
    let jail = "/etc/fail2ban/jail.d/99-temper.local";
    let content = format!(
        "# Managed by temper - fail2ban SSH protection\n[DEFAULT]\nbackend = {}\nbanaction = {}\nbanaction_allports = {}\nbantime = {}\nbantime.increment = true\nbantime.factor = 1\nfindtime = {}\nmaxretry = {}\nignoreip = {}\n\n[sshd]\nenabled = true\nport = {}\nbackend = {}\n",
        s.fail2ban_backend,
        banaction,
        banaction_allports,
        s.fail2ban_bantime,
        s.fail2ban_findtime,
        s.fail2ban_maxretry,
        ignoreip,
        ctx.ssh_port_effective,
        s.fail2ban_backend
    );
    let jail_changed = ctx.write_config_file(jail, 0o644, &content);

    let test_ok = Command::new("fail2ban-client")
        .arg("-t")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !test_ok {
        ctx.log.error(&format!(
            "fail2ban configuration test failed - rolling back {}",
            jail
        ));
        ctx.restore_from_backup(jail);
        return Err(anyhow::anyhow!("fail2ban configuration test failed"));
    }
    ctx.log.ok(&format!(
        "fail2ban configuration test passed (banaction={}, port={})",
        banaction, ctx.ssh_port_effective
    ));

    if ctx.is_systemd() {
        if ctx.service_active("fail2ban") {
            if jail_changed {
                ctx.run_cmd("Restart fail2ban", &["systemctl", "restart", "fail2ban"])?;
            } else {
                ctx.log
                    .debug("fail2ban jail unchanged; not restarting fail2ban");
            }
        } else {
            ctx.run_cmd(
                "Enable and start fail2ban",
                &["systemctl", "enable", "--now", "fail2ban"],
            )?;
        }
    } else {
        ctx.log
            .warn("systemd is not running; fail2ban configured but not started");
    }
    ctx.log.ok(&format!(
        "fail2ban configured: jail sshd on port {}, ignoreip='{}'",
        ctx.ssh_port_effective, ignoreip
    ));
    Ok(())
}

fn systemd_unit_listed(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["list-unit-files", "--no-legend", unit])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .any(|l| l.starts_with(unit))
        })
        .unwrap_or(false)
}

/// Pure DNF5 version detection from `dnf --version` output.
pub fn is_dnf5_version(text: &str) -> bool {
    text.to_ascii_lowercase().contains("dnf5")
}

/// Package that provides dnf-automatic on the detected DNF generation.
fn dnf_automatic_package(dnf5: bool) -> &'static str {
    if dnf5 {
        "dnf5-plugin-automatic"
    } else {
        "dnf-automatic"
    }
}

/// Pick the first installed dnf-automatic systemd timer in preference order.
fn select_dnf_automatic_timer(unit_exists: impl Fn(&str) -> bool) -> Option<&'static str> {
    ["dnf5-automatic.timer", "dnf-automatic.timer"]
        .into_iter()
        .find(|unit| unit_exists(unit))
}

/// Derivatives ship their security pocket under `${distro_id}:${codename}-security`.
fn unattended_extra_origin(os_id: &str) -> &'static str {
    match os_id {
        "mint" | "linuxmint" | "pop" | "kali" | "raspbian" | "devuan" => {
            "    \"${distro_id}:${distro_codename}-security\";\n"
        }
        _ => "",
    }
}

fn dnf_is_v5() -> bool {
    if have("dnf5") {
        return true;
    }
    Command::new("dnf")
        .arg("--version")
        .output()
        .map(|o| {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            is_dnf5_version(&combined)
        })
        .unwrap_or(false)
}

pub fn valid_reboot_time(value: &str) -> bool {
    value
        .split_once(':')
        .map(|(h, m)| {
            h.len() == 2
                && m.len() == 2
                && h.chars().all(|c| c.is_ascii_digit())
                && m.chars().all(|c| c.is_ascii_digit())
                && h.parse::<u8>().map(|n| n <= 23).unwrap_or(false)
                && m.parse::<u8>().map(|n| n <= 59).unwrap_or(false)
        })
        .unwrap_or(false)
}

pub fn unattended_upgrades_configure(ctx: &mut Ctx) -> Result<()> {
    if !is_truthy(&ctx.settings.unattended_upgrades) {
        ctx.log
            .info("Automatic security updates disabled (TEMPER_UNATTENDED_UPGRADES=0)");
        return Ok(());
    }
    let auto_reboot = if is_truthy(&ctx.settings.unattended_auto_reboot) {
        "true"
    } else {
        "false"
    };
    let rt = ctx.settings.unattended_reboot_time.clone();
    // Validate by characters: byte slicing would panic on a multibyte value.
    let time_ok = valid_reboot_time(&rt);
    if !time_ok {
        ctx.log.error(&format!(
            "Invalid TEMPER_UNATTENDED_REBOOT_TIME '{}' (expected HH:MM)",
            rt
        ));
        return Err(anyhow::anyhow!("invalid reboot time"));
    }

    if ctx.env.os_family == "debian" {
        if ctx.dry_run {
            ctx.log.info(&format!(
                "[dry-run] would install unattended-upgrades, configure security-only origins (automatic reboot: {} at {}) and enable apt daily timers",
                auto_reboot, rt
            ));
            return Ok(());
        }
        if !pkg_is_installed(ctx, "unattended-upgrades") {
            pm_refresh_once(ctx)?;
            if pm_install(ctx, &["unattended-upgrades".to_string()]).is_err() {
                ctx.log.error("Could not install unattended-upgrades");
                return Err(anyhow::anyhow!("unattended-upgrades install failed"));
            }
        }
        ctx.write_config_file(
            "/etc/apt/apt.conf.d/20auto-upgrades",
            0o644,
            "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\nAPT::Periodic::AutocleanInterval \"7\";\n",
        );
        let extra_origin = unattended_extra_origin(&ctx.env.os_id);
        let content = format!(
            "// Managed by temper - security-only unattended upgrades\nUnattended-Upgrade::Origins-Pattern {{\n    \"origin=Debian,codename=${{distro_codename}},label=Debian-Security\";\n    \"origin=Debian,codename=${{distro_codename}}-security,label=Debian-Security\";\n    \"origin=Ubuntu,archive=${{distro_codename}}-security\";\n    \"origin=Ubuntu,archive=${{distro_codename}}-security,label=Ubuntu\";\n    \"origin=UbuntuESM,suite=${{distro_codename}}-infra-security\";\n    \"origin=UbuntuESM,suite=${{distro_codename}}-apps-security\";\n{}}};\nUnattended-Upgrade::Automatic-Reboot \"{}\";\nUnattended-Upgrade::Automatic-Reboot-Time \"{}\";\nUnattended-Upgrade::Remove-Unused-Kernel-Packages \"true\";\nUnattended-Upgrade::Remove-Unused-Dependencies \"true\";\n",
            extra_origin, auto_reboot, rt
        );
        ctx.write_config_file(
            "/etc/apt/apt.conf.d/52-temper-unattended-upgrades",
            0o644,
            &content,
        );
        if ctx.is_systemd() {
            for u in ["apt-daily.timer", "apt-daily-upgrade.timer"] {
                if systemd_unit_listed(u) {
                    let _ = ctx.run_cmd(
                        &format!("Enable and start {}", u),
                        &["systemctl", "enable", "--now", u],
                    );
                }
            }
        }
        ctx.log.ok(&format!(
            "Unattended security upgrades configured (auto-reboot: {})",
            auto_reboot
        ));
    } else {
        let reboot_policy = if auto_reboot == "true" {
            "when-needed"
        } else {
            "never"
        };
        let dnf5 = dnf_is_v5();
        if ctx.dry_run {
            let pkg = dnf_automatic_package(dnf5);
            ctx.log.info(&format!(
                "[dry-run] would install {} (falling back to dnf-automatic if unavailable), write /etc/dnf/automatic.conf (upgrade_type=security, apply_updates=yes, reboot={}) and enable dnf5-automatic.timer or dnf-automatic.timer",
                pkg, reboot_policy
            ));
            return Ok(());
        }
        let pkg = dnf_automatic_package(dnf5);
        if dnf5 {
            if !pkg_is_installed(ctx, pkg) {
                pm_refresh_once(ctx)?;
                if pm_install(ctx, &[pkg.to_string()]).is_err() {
                    ctx.log.warn(
                        "Could not install dnf5-plugin-automatic; falling back to dnf-automatic",
                    );
                    let fallback = dnf_automatic_package(false);
                    if !pkg_is_installed(ctx, fallback)
                        && pm_install(ctx, &[fallback.to_string()]).is_err()
                    {
                        ctx.log.error("Could not install dnf-automatic");
                        return Err(anyhow::anyhow!("dnf-automatic install failed"));
                    }
                }
            }
        } else if !pkg_is_installed(ctx, pkg) {
            pm_refresh_once(ctx)?;
            if pm_install(ctx, &[pkg.to_string()]).is_err() {
                ctx.log.error("Could not install dnf-automatic");
                return Err(anyhow::anyhow!("dnf-automatic install failed"));
            }
        }
        let content = format!(
            "# Managed by temper - security-only automatic updates\n[commands]\nupgrade_type = security\ndownload_updates = yes\napply_updates = yes\nreboot = {}\n",
            reboot_policy
        );
        ctx.write_config_file("/etc/dnf/automatic.conf", 0o644, &content);
        if ctx.is_systemd() {
            if let Some(unit) = select_dnf_automatic_timer(systemd_unit_listed) {
                let _ = ctx.run_cmd(
                    &format!("Enable and start {}", unit),
                    &["systemctl", "enable", "--now", unit],
                );
            }
        }
        ctx.log.ok(&format!(
            "dnf-automatic security updates configured (reboot: {})",
            reboot_policy
        ));
    }
    Ok(())
}

pub fn summary(settings: &Settings, ssh_port_effective: &str, os_family: &str) -> String {
    let fw = if os_family == "debian" {
        "ufw"
    } else {
        "firewalld"
    };
    let mut out = String::new();
    out.push_str(&format!(
        "  Firewall ({}): {} | allow SSH {}/tcp + extra ports: {}\n",
        fw,
        summary_state(&settings.firewall),
        ssh_port_effective,
        if settings.firewall_ports.is_empty() {
            "none"
        } else {
            &settings.firewall_ports
        }
    ));
    out.push_str(&format!(
        "  Docker firewall (DOCKER-USER) protection: {}\n",
        summary_state(&settings.firewall_docker_protect)
    ));
    out.push_str(&format!(
        "  Firewall default incoming: {} | disable ping: {}\n",
        if settings.firewall_default_incoming.trim().is_empty() {
            "deny"
        } else {
            &settings.firewall_default_incoming
        },
        summary_state(&settings.firewall_disable_ping)
    ));
    out.push_str(&format!(
        "  fail2ban: {} | backend={} banaction={} port={} bantime={} findtime={} maxretry={}\n",
        summary_state(&settings.fail2ban),
        settings.fail2ban_backend,
        settings.fail2ban_banaction,
        ssh_port_effective,
        settings.fail2ban_bantime,
        settings.fail2ban_findtime,
        settings.fail2ban_maxretry
    ));
    out.push_str(&format!(
        "  fail2ban ignoreip extras: {} | trust current SSH client: {}\n",
        if settings.fail2ban_ignoreip.is_empty() {
            "none"
        } else {
            &settings.fail2ban_ignoreip
        },
        settings.fail2ban_ignore_ssh_client
    ));
    out.push_str(&format!(
        "  automatic security updates: {} (auto-reboot: {} at {})\n",
        summary_state(&settings.unattended_upgrades),
        summary_state(&settings.unattended_auto_reboot),
        settings.unattended_reboot_time
    ));
    out.push_str(&format!(
        "  MAC (SELinux/AppArmor) mode: {}\n",
        if settings.mac_mode.trim().is_empty() {
            "keep"
        } else {
            &settings.mac_mode
        }
    ));
    out
}

pub fn ssh_module_selected(modules: &str) -> bool {
    let raw = modules.trim();
    raw.is_empty()
        || raw.eq_ignore_ascii_case("all")
        || raw
            .split([',', ' '])
            .any(|m| m.trim().eq_ignore_ascii_case("ssh"))
}

/// Resolve the port the security module must protect. When the SSH module is
/// not part of this run, prefer the port sshd is actually configured on.
pub fn effective_ssh_port(modules: &str, configured_port: &str, live_port: Option<&str>) -> String {
    if ssh_module_selected(modules) && valid_port(configured_port) {
        return configured_port.to_string();
    }
    if let Some(live) = live_port.filter(|p| valid_port(p)) {
        return live.to_string();
    }
    configured_port.to_string()
}

fn live_ssh_port() -> Option<String> {
    crate::sshcfg::collect_ssh_config("")
        .config
        .get(0)
        .parse::<u16>()
        .ok()
        .map(|p| p.to_string())
        .filter(|p| valid_port(p))
}

pub fn run(ctx: &mut Ctx) -> Result<()> {
    let configured_port = ctx.settings.ssh_port.clone();
    let live = if ssh_module_selected(&ctx.settings.modules) && valid_port(&configured_port) {
        None
    } else {
        live_ssh_port()
    };
    ctx.ssh_port_effective =
        effective_ssh_port(&ctx.settings.modules, &configured_port, live.as_deref());
    let mut rc = false;
    if let Err(e) = firewall_configure(ctx) {
        ctx.log.error(&e.to_string());
        rc = true;
    }
    if let Err(e) = firewall_configure_docker_protection(ctx) {
        ctx.log.error(&e.to_string());
        rc = true;
    }
    if let Err(e) = fail2ban_configure(ctx) {
        ctx.log.error(&e.to_string());
        rc = true;
    }
    if let Err(e) = unattended_upgrades_configure(ctx) {
        ctx.log.error(&e.to_string());
        rc = true;
    }
    if let Err(e) = mac_configure(ctx) {
        ctx.log.error(&e.to_string());
        rc = true;
    }
    if rc {
        Err(anyhow::anyhow!("security module failed"))
    } else {
        Ok(())
    }
}

pub fn uninstall(ctx: &mut Ctx, _purge_packages: bool) -> Result<()> {
    let firewall_enabled_by_temper = ctx
        .manifest_entry("security")
        .and_then(|e| e.meta.get("firewall_enabled_by_temper").cloned())
        .map(|v| is_truthy(&v))
        .unwrap_or(false);
    let configured_backend = ctx
        .manifest_entry("security")
        .and_then(|e| e.meta.get("firewall_backend").cloned())
        .unwrap_or_else(|| crate::firewall::backend().to_string());
    crate::uninstall::apply_manifest_revert(ctx, "security");
    for path in [
        "/etc/fail2ban/jail.d/99-temper.local",
        "/usr/local/sbin/temper-docker-firewall.sh",
        "/etc/systemd/system/temper-docker-firewall.service",
    ] {
        crate::uninstall::purge_unmanifested(ctx, "security", path);
    }
    if ctx.is_systemd() {
        if systemd_unit_listed("temper-docker-firewall.service") {
            let _ = ctx.run_cmd(
                "Disable temper-docker-firewall.service",
                &[
                    "systemctl",
                    "disable",
                    "--now",
                    "temper-docker-firewall.service",
                ],
            );
        }
        let _ = ctx.run_cmd(
            "Reload systemd manager configuration",
            &["systemctl", "daemon-reload"],
        );
    }
    crate::uninstall::purge_unmanifested(
        ctx,
        "security",
        "/etc/apt/apt.conf.d/52-temper-unattended-upgrades",
    );
    if !crate::uninstall::manifest_handled(ctx, "security", "/etc/apt/apt.conf.d/20auto-upgrades") {
        ctx.purge_file("/etc/apt/apt.conf.d/20auto-upgrades");
    }
    if !crate::uninstall::manifest_handled(ctx, "security", "/etc/dnf/automatic.conf") {
        if let Ok(text) = fs::read_to_string("/etc/dnf/automatic.conf") {
            if text.contains("Managed by temper") {
                ctx.purge_file("/etc/dnf/automatic.conf");
            }
        }
    }
    if firewall_enabled_by_temper {
        match configured_backend.as_str() {
            "ufw" => {
                if have("ufw") {
                    let _ = ctx.run_cmd("Disable UFW firewall", &["ufw", "disable"]);
                }
            }
            "firewalld" if have("firewall-cmd") && ctx.is_systemd() => {
                let _ = ctx.run_cmd(
                    "Stop and disable firewalld",
                    &["systemctl", "disable", "--now", "firewalld"],
                );
            }
            _ => {}
        }
    } else {
        ctx.log
            .info("Firewall was not enabled by temper; leaving firewall state unchanged");
    }
    ctx.log.info("security module reverted");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_policy_and_mac_mode_validation() {
        assert_eq!(normalize_firewall_default_incoming("deny").unwrap(), "deny");
        assert_eq!(
            normalize_firewall_default_incoming(" REJECT ").unwrap(),
            "reject"
        );
        assert_eq!(normalize_firewall_default_incoming("").unwrap(), "deny");
        assert!(normalize_firewall_default_incoming("allow").is_err());
        assert!(normalize_firewall_default_incoming("drop").is_err());

        assert_eq!(normalize_mac_mode("").unwrap(), "keep");
        assert_eq!(normalize_mac_mode("keep").unwrap(), "keep");
        assert_eq!(normalize_mac_mode("enforcing").unwrap(), "enforcing");
        assert_eq!(normalize_mac_mode("PERMISSIVE").unwrap(), "permissive");
        assert!(normalize_mac_mode("disabled").is_err());
    }

    #[test]
    fn mac_configure_skips_on_keep_and_rejects_invalid_modes() {
        let mut ctx = Ctx::new(crate::config::Settings::default(), false, true, false);
        mac_configure(&mut ctx).expect("keep mode is a no-op");
        let log =
            std::fs::read_to_string(ctx.log_file_path().expect("dry-run context has a log file"))
                .unwrap_or_default();
        assert!(log.contains("MAC mode unchanged"), "{log}");

        let mut ctx = Ctx::new(
            crate::config::Settings {
                mac_mode: "weird".into(),
                ..Default::default()
            },
            false,
            true,
            false,
        );
        assert!(mac_configure(&mut ctx).is_err());
    }

    #[test]
    fn firewall_dry_run_mentions_policy_and_icmp_settings() {
        let settings = Settings {
            firewall_default_incoming: "reject".into(),
            firewall_disable_ping: "1".into(),
            ..Default::default()
        };
        let mut ctx = Ctx::new(settings, false, true, false);
        firewall_configure(&mut ctx).expect("dry-run firewall with reject policy");
        let log =
            std::fs::read_to_string(ctx.log_file_path().expect("dry-run context has a log file"))
                .unwrap_or_default();
        assert!(log.contains("default reject incoming"), "{log}");
        assert!(log.contains("/etc/sysctl.d/99-temper-icmp.conf"), "{log}");
    }

    #[test]
    fn firewall_port_parsing() {
        assert_eq!(
            firewall_parse_ports("80/tcp, 443/udp 8080 9000:9010/tcp").unwrap(),
            vec!["80/tcp", "443/udp", "8080", "9000:9010/tcp"]
        );
        assert_eq!(
            firewall_parse_ports("http, https wireguard 8080/tcp").unwrap(),
            vec!["http", "https", "wireguard", "8080/tcp"]
        );
        assert_eq!(
            firewall_parse_ports("dns,9000:9010/udp").unwrap(),
            vec!["dns", "9000:9010/udp"]
        );
        assert!(firewall_parse_ports("80/icmp").is_err());
        assert!(firewall_parse_ports("9000:8000/tcp").is_err());
        assert!(firewall_parse_ports("bad!service").is_err());
        // Invalid ports/ranges must never be accepted as service names.
        assert!(firewall_parse_ports("99999").is_err());
        assert!(firewall_parse_ports("0").is_err());
        assert!(firewall_parse_ports("9000-8000").is_err());
    }

    #[test]
    fn firewall_ufw_entries_expand_catalog_services() {
        let entries = firewall_ufw_entries(&[
            "http".into(),
            "dns".into(),
            "8080/tcp".into(),
            "custom-svc".into(),
        ]);
        assert_eq!(
            entries,
            vec!["80/tcp", "53/tcp", "53/udp", "8080/tcp", "custom-svc"]
        );
    }

    #[test]
    fn firewall_dry_run_lists_named_services() {
        let settings = Settings {
            firewall_ports: "http,wireguard,8080/tcp".into(),
            firewall_disable_ping: "1".into(),
            ..Default::default()
        };
        let mut ctx = Ctx::new(settings, false, true, false);
        firewall_configure(&mut ctx).expect("dry-run firewall with services");
        let log =
            std::fs::read_to_string(ctx.log_file_path().expect("dry-run context has a log file"))
                .unwrap_or_default();
        assert!(log.contains("ports/services"), "{log}");
        assert!(log.contains("http"), "{log}");
        assert!(log.contains("wireguard"), "{log}");
        assert!(log.contains("8080/tcp"), "{log}");
    }

    #[test]
    fn firewalld_port_normalization_converts_ranges_and_adds_proto() {
        assert_eq!(normalize_firewalld_port("8080"), "8080/tcp");
        assert_eq!(normalize_firewalld_port("9000:9010"), "9000-9010/tcp");
        assert_eq!(normalize_firewalld_port("9000:9010/tcp"), "9000-9010/tcp");
        assert_eq!(normalize_firewalld_port("80/tcp"), "80/tcp");
        assert_eq!(normalize_firewalld_port("443/udp"), "443/udp");
        assert_eq!(normalize_firewalld_port("9000:9010/udp"), "9000-9010/udp");
    }

    #[test]
    fn security_resolves_live_ssh_port_when_ssh_module_not_selected() {
        assert_eq!(effective_ssh_port("security", "22", Some("2222")), "2222");
        assert_eq!(
            effective_ssh_port("security,firewall", "22", Some("2200")),
            "2200"
        );
        assert_eq!(effective_ssh_port("security", "22", None), "22");
        // When the ssh module IS selected, its configured port wins.
        assert_eq!(
            effective_ssh_port("ssh,security", "2222", Some("2200")),
            "2222"
        );
        assert_eq!(effective_ssh_port("all", "2222", Some("2200")), "2222");
        // An invalid live value falls back to the configured port.
        assert_eq!(effective_ssh_port("security", "22", Some("0")), "22");
    }

    #[test]
    fn fail2ban_ignoreip_includes_client_and_extras() {
        let s = Settings {
            fail2ban_ignoreip: "10.1.2.3, bad ip".into(),
            ..Default::default()
        };
        let out = fail2ban_build_ignoreip(&s, Some("203.0.113.9"));
        assert!(out.starts_with("127.0.0.1/8 ::1"));
        assert!(out.contains("10.1.2.3"));
        assert!(out.contains("203.0.113.9"));
        assert!(!out.contains("bad"));
        let s2 = Settings {
            fail2ban_ignoreip: "10.1.2.3, bad ip".into(),
            fail2ban_ignore_ssh_client: "no".into(),
            ..Default::default()
        };
        let out2 = fail2ban_build_ignoreip(&s2, Some("203.0.113.9"));
        assert!(!out2.contains("203.0.113.9"));
    }

    #[test]
    fn reboot_time_validation_is_char_safe() {
        assert!(valid_reboot_time("02:00"));
        assert!(valid_reboot_time("23:59"));
        assert!(valid_reboot_time("00:00"));
        assert!(!valid_reboot_time("24:00"));
        assert!(!valid_reboot_time("02:60"));
        assert!(!valid_reboot_time("2:00"));
        assert!(!valid_reboot_time(""));
        // A multibyte value of byte length 5 used to panic on slicing.
        assert!(!valid_reboot_time("12é0"));
        assert!(!valid_reboot_time("é:30"));
    }

    #[test]
    fn banaction_modes() {
        assert_eq!(
            fail2ban_effective_banaction("auto", true).unwrap(),
            "nftables-multiport"
        );
        assert_eq!(
            fail2ban_effective_banaction("iptables-multiport", true).unwrap(),
            "iptables-multiport"
        );
        assert!(fail2ban_effective_banaction("bad action", true).is_err());
    }

    #[test]
    fn docker_guard_assets_and_dry_run_logs_expected_paths() {
        assert!(DOCKER_GUARD_SCRIPT.contains("-A DOCKER-USER -j DROP"));
        assert!(
            DOCKER_GUARD_SCRIPT.contains("-m conntrack --ctstate RELATED,ESTABLISHED -j RETURN")
        );
        assert!(DOCKER_GUARD_SCRIPT.contains("-i lo -j RETURN"));
        assert!(DOCKER_GUARD_SCRIPT.contains("-i docker0 -j RETURN"));
        assert!(DOCKER_GUARD_SCRIPT.contains("-i br-+ -j RETURN"));
        assert!(DOCKER_GUARD_UNIT.contains("After=docker.service"));
        assert!(DOCKER_GUARD_UNIT.contains("Requires=docker.service"));
        assert!(DOCKER_GUARD_UNIT.contains("PartOf=docker.service"));
        assert!(DOCKER_GUARD_UNIT.contains("ExecStart=/usr/local/sbin/temper-docker-firewall.sh"));
        assert!(DOCKER_GUARD_UNIT.contains("WantedBy=multi-user.target"));

        let script = "/usr/local/sbin/temper-docker-firewall.sh";
        let unit = "/etc/systemd/system/temper-docker-firewall.service";
        let settings = Settings {
            firewall_docker_protect: "1".into(),
            container_runtime: "docker".into(),
            ..Default::default()
        };
        let mut ctx = Ctx::new(settings, false, true, false);
        // Exercise the write/dry-run path independently of whether this host
        // has Docker or a podman-docker shim installed.
        firewall_configure_docker_protection_with(&mut ctx, false)
            .expect("docker guard dry-run should succeed");
        assert!(!Path::new(script).exists());
        assert!(!Path::new(unit).exists());
        let log =
            std::fs::read_to_string(ctx.log_file_path().expect("dry-run context has a log file"))
                .unwrap_or_default();
        assert!(
            log.contains(&format!("[dry-run] would write {} (mode 0755)", script)),
            "{log}"
        );
        assert!(
            log.contains(&format!("[dry-run] would write {} (mode 0644)", unit)),
            "{log}"
        );
        assert!(
            log.contains("[dry-run] would enable temper-docker-firewall.service (DOCKER-USER guard applied once Docker is running)"),
            "{log}"
        );
    }

    #[test]
    fn docker_guard_skips_podman_docker_shim() {
        assert!(!docker_guard_applicable(true, true, "docker", true));
        assert!(!docker_guard_applicable(false, false, "docker", true));
        assert!(!docker_guard_applicable(true, false, "podman", true));
        assert!(docker_guard_applicable(false, false, "docker", false));
        assert!(docker_guard_applicable(true, false, "podman", false));
        assert!(docker_guard_applicable(false, true, "podman", false));
        assert!(!docker_guard_applicable(false, false, "podman", false));
    }

    #[test]
    fn docker_guard_disabled_setting_is_a_noop() {
        let settings = Settings {
            firewall_docker_protect: "0".into(),
            ..Default::default()
        };
        let mut ctx = Ctx::new(settings, false, true, false);
        firewall_configure_docker_protection(&mut ctx).expect("disabled guard should be a no-op");
        let log =
            std::fs::read_to_string(ctx.log_file_path().expect("dry-run context has a log file"))
                .unwrap_or_default();
        assert!(!log.contains("temper-docker-firewall"), "{log}");
        assert!(
            !log.contains("[dry-run] would write /usr/local/sbin/temper-docker-firewall.sh"),
            "{log}"
        );
    }

    #[test]
    fn dnf5_version_detection_and_automatic_updates_selection() {
        assert!(is_dnf5_version("dnf5 version 5.2.10.0\n"));
        assert!(is_dnf5_version("DNF5 5.0\n"));
        assert!(!is_dnf5_version("dnf version 4.21.1\n"));
        assert!(!is_dnf5_version(""));

        assert_eq!(dnf_automatic_package(true), "dnf5-plugin-automatic");
        assert_eq!(dnf_automatic_package(false), "dnf-automatic");
        assert_eq!(
            select_dnf_automatic_timer(|u| u == "dnf5-automatic.timer"),
            Some("dnf5-automatic.timer")
        );
        assert_eq!(
            select_dnf_automatic_timer(|u| u == "dnf-automatic.timer"),
            Some("dnf-automatic.timer")
        );
        assert_eq!(
            select_dnf_automatic_timer(|u| {
                u == "dnf5-automatic.timer" || u == "dnf-automatic.timer"
            }),
            Some("dnf5-automatic.timer")
        );
        assert_eq!(select_dnf_automatic_timer(|_| false), None);
    }

    #[test]
    fn unattended_origin_includes_derivative_security_pocket() {
        for id in ["mint", "pop", "kali", "raspbian", "devuan"] {
            let line = unattended_extra_origin(id);
            assert!(
                line.contains("${distro_id}:${distro_codename}-security"),
                "{id}: {line}"
            );
        }
        for id in ["debian", "ubuntu", "rhel", ""] {
            assert_eq!(unattended_extra_origin(id), "", "{id}");
        }
    }
}
