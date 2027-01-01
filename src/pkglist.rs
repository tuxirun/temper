// SPDX-License-Identifier: AGPL-3.0-or-later

//! Grouped package checklist backing the Setup tab's package picker.
//! The stored value is still the same comma-separated `TEMPER_PACKAGES`
//! string, so existing env vars and saved config files keep working.

use crate::sys::cmd::have;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::OnceLock;

/// Virtual checklist choice for `lsd` plus temper's shared configuration.
/// It is never serialized into TEMPER_PACKAGES or passed to a package manager.
pub const LSD_WITH_CONFIG: &str = "lsd+config";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageItem {
    pub name: &'static str,
    pub label: &'static str,
    pub binary: &'static str,
    /// Selected in the default `TEMPER_PACKAGES` list.
    pub default: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageGroup {
    pub title: &'static str,
    pub items: &'static [PackageItem],
}

impl PackageGroup {
    pub fn selected_count(&self, selected: &BTreeSet<String>) -> usize {
        self.items
            .iter()
            .filter(|item| selected.contains(item.name))
            .map(|item| stored_package_name(item.name))
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// The lsd pair is mutually exclusive: "all" means every regular item plus
    /// `lsd + default config`, never both lsd rows.
    pub fn all_selected(&self, selected: &BTreeSet<String>) -> bool {
        let has_lsd_pair = self.items.iter().any(|i| i.name == LSD_WITH_CONFIG);
        self.items
            .iter()
            .filter(|item| !(has_lsd_pair && item.name == "lsd"))
            .all(|item| selected.contains(item.name))
            && (!has_lsd_pair || (selected.contains(LSD_WITH_CONFIG) && !selected.contains("lsd")))
    }
}

pub const GROUPS: &[PackageGroup] = &[
    PackageGroup {
        title: "Core & Transfer",
        items: &[
            PackageItem {
                name: "curl",
                label: "curl (HTTP client)",
                binary: "curl",
                default: true,
            },
            PackageItem {
                name: "wget",
                label: "wget",
                binary: "wget",
                default: true,
            },
            PackageItem {
                name: "git",
                label: "git",
                binary: "git",
                default: true,
            },
            PackageItem {
                name: "rsync",
                label: "rsync",
                binary: "rsync",
                default: true,
            },
            PackageItem {
                name: "unzip",
                label: "unzip",
                binary: "unzip",
                default: true,
            },
            PackageItem {
                name: "ca-certificates",
                label: "ca-certificates",
                binary: "update-ca-certificates",
                default: true,
            },
            PackageItem {
                name: "gnupg",
                label: "gnupg",
                binary: "gpg",
                default: true,
            },
            PackageItem {
                name: "iproute2",
                label: "iproute2",
                binary: "ip",
                default: true,
            },
            PackageItem {
                name: "zstd",
                label: "zstd",
                binary: "zstd",
                default: true,
            },
        ],
    },
    PackageGroup {
        title: "Monitoring & Diagnostics",
        items: &[
            PackageItem {
                name: "htop",
                label: "htop",
                binary: "htop",
                default: true,
            },
            PackageItem {
                name: "btop",
                label: "btop (optional)",
                binary: "btop",
                default: true,
            },
            PackageItem {
                name: "ncdu",
                label: "ncdu (disk usage)",
                binary: "ncdu",
                default: true,
            },
            PackageItem {
                name: "mtr",
                label: "mtr (trace route)",
                binary: "mtr",
                default: true,
            },
            PackageItem {
                name: "dnsutils",
                label: "dnsutils (dig/nslookup)",
                binary: "dig",
                default: true,
            },
            PackageItem {
                name: "lsof",
                label: "lsof",
                binary: "lsof",
                default: true,
            },
            PackageItem {
                name: "tcpdump",
                label: "tcpdump",
                binary: "tcpdump",
                default: true,
            },
            PackageItem {
                name: "jq",
                label: "jq",
                binary: "jq",
                default: true,
            },
        ],
    },
    PackageGroup {
        title: "Shell & Editors",
        items: &[
            PackageItem {
                name: "tmux",
                label: "tmux",
                binary: "tmux",
                default: true,
            },
            PackageItem {
                name: "vim",
                label: "vim",
                binary: "vim",
                default: false,
            },
            PackageItem {
                name: "nano",
                label: "nano",
                binary: "nano",
                default: true,
            },
            PackageItem {
                name: "tree",
                label: "tree",
                binary: "tree",
                default: false,
            },
            PackageItem {
                name: "less",
                label: "less",
                binary: "less",
                default: false,
            },
            PackageItem {
                name: "lsd",
                label: "lsd (package only)",
                binary: "lsd",
                default: false,
            },
            PackageItem {
                name: LSD_WITH_CONFIG,
                label: "Modern ls replacement + default config",
                binary: "lsd",
                default: true,
            },
            PackageItem {
                name: "bash-completion",
                label: "bash-completion (tab completion)",
                binary: "bash-completion",
                default: true,
            },
        ],
    },
    PackageGroup {
        title: "Server & Feature Tools",
        items: &[
            PackageItem {
                name: "wireguard-tools",
                label: "WireGuard VPN tools (VPN menu)",
                binary: "wg",
                default: false,
            },
            PackageItem {
                name: "certbot",
                label: "Let's Encrypt TLS client (Certs menu)",
                binary: "certbot",
                default: false,
            },
            PackageItem {
                name: "fail2ban",
                label: "Intrusion prevention (Fail2ban menu)",
                binary: "fail2ban-client",
                default: false,
            },
            PackageItem {
                name: "tuned",
                label: "Performance tuning daemon (Kernel menu)",
                binary: "tuned-adm",
                default: false,
            },
            PackageItem {
                name: "smartmontools",
                label: "Disk SMART diagnostics (Storage/Hardware)",
                binary: "smartctl",
                default: false,
            },
            PackageItem {
                name: "gh",
                label: "GitHub CLI (official repo)",
                binary: "gh",
                default: false,
            },
        ],
    },
];

/// Every known item in display order.
pub fn all_items() -> Vec<&'static PackageItem> {
    GROUPS.iter().flat_map(|g| g.items.iter()).collect()
}

/// The real distro package represented by a checklist row.
pub fn stored_package_name(name: &str) -> &str {
    if name == LSD_WITH_CONFIG {
        "lsd"
    } else {
        name
    }
}

/// Convert UI-only choices to real package names and remove duplicates.
pub fn normalize_selected(selected: &BTreeSet<String>) -> BTreeSet<String> {
    selected
        .iter()
        .map(|name| stored_package_name(name).to_string())
        .collect()
}

pub fn item_display_name(item: &PackageItem) -> &str {
    if item.name == LSD_WITH_CONFIG {
        "lsd + default config"
    } else {
        item.name
    }
}

/// Comma-separated default selection built from the `default` flags in
/// display order. Virtual UI choices are always mapped to real packages.
pub fn default_packages_csv() -> &'static str {
    static DEFAULTS: OnceLock<String> = OnceLock::new();
    DEFAULTS
        .get_or_init(|| {
            let mut names: Vec<&str> = Vec::new();
            for item in all_items().into_iter().filter(|i| i.default) {
                let name = stored_package_name(item.name);
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            names.join(",")
        })
        .as_str()
}

pub fn is_known(name: &str) -> bool {
    all_items().iter().any(|i| i.name == name)
}

pub fn parse_selected(csv: &str) -> BTreeSet<String> {
    csv.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Serialise the selection back to a comma list: known entries in display
/// order first, then any custom (unknown) entries in their original order.
pub fn sync_to_csv(selected: &BTreeSet<String>, original: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for item in all_items() {
        if selected.contains(item.name) {
            let name = stored_package_name(item.name).to_string();
            if !out.contains(&name) {
                out.push(name);
            }
        }
    }
    for token in original.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let stored = stored_package_name(token);
        if !is_known(token) && selected.contains(token) && !out.iter().any(|o| o == stored) {
            out.push(stored.to_string());
        }
    }
    out.join(",")
}

fn have_any(binaries: &[&str]) -> bool {
    binaries.iter().any(|b| have(b))
}

fn ca_certificates_installed(
    update_ca_certificates: bool,
    update_ca_trust: bool,
    rhel_bundle: bool,
    debian_bundle: bool,
) -> bool {
    update_ca_certificates || update_ca_trust || rhel_bundle || debian_bundle
}

fn bash_completion_installed(debian_hook: bool, legacy_hook: bool) -> bool {
    debian_hook || legacy_hook
}

fn lsd_with_config_installed(lsd_available: bool, config_exists: bool) -> bool {
    lsd_available && config_exists
}

/// Whether a checklist item is present on this host without spawning a
/// package manager. Most items ship a command on PATH; a few use their real
/// distro-specific tooling/bundles (`ca-certificates`, `bash-completion`) or
/// sbin paths on RHEL-family hosts.
pub fn item_installed(item: &PackageItem) -> bool {
    match item.name {
        "ca-certificates" => ca_certificates_installed(
            have("update-ca-certificates"),
            have("update-ca-trust"),
            Path::new("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem").exists(),
            Path::new("/etc/ssl/certs/ca-certificates.crt").exists(),
        ),
        "bash-completion" => bash_completion_installed(
            Path::new("/usr/share/bash-completion/bash_completion").exists(),
            Path::new("/etc/bash_completion").exists(),
        ),
        "dnsutils" => have_any(&["dig", "nslookup", "/usr/bin/dig", "/usr/bin/nslookup"]),
        "gnupg" => have_any(&["gpg", "/usr/bin/gpg", "/bin/gpg"]),
        "iproute2" => have_any(&["ip", "/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"]),
        "mtr" => have_any(&["mtr", "/usr/bin/mtr", "/usr/sbin/mtr"]),
        "tcpdump" => have_any(&["tcpdump", "/usr/bin/tcpdump", "/usr/sbin/tcpdump"]),
        "vim" => have_any(&["vim", "/usr/bin/vim", "/bin/vim"]),
        "nano" => have_any(&["nano", "/usr/bin/nano", "/bin/nano"]),
        "wireguard-tools" => have_any(&["wg", "/usr/bin/wg"]),
        "certbot" => have_any(&["certbot", "/usr/bin/certbot"]),
        "fail2ban" => have_any(&[
            "fail2ban-client",
            "/usr/bin/fail2ban-client",
            "/usr/sbin/fail2ban-client",
        ]),
        "tuned" => have_any(&["tuned-adm", "/usr/bin/tuned-adm", "/usr/sbin/tuned-adm"]),
        "smartmontools" => have_any(&["smartctl", "/usr/bin/smartctl", "/usr/sbin/smartctl"]),
        "gh" => have_any(&["gh", "/usr/bin/gh", "/usr/local/bin/gh"]),
        LSD_WITH_CONFIG => {
            lsd_with_config_installed(have("lsd"), Path::new("/etc/lsd/config.yaml").is_file())
        }
        _ => have(item.binary),
    }
}

/// Which of the known packages have their binary on PATH right now.
#[allow(dead_code)]
pub fn installed_known(selected: &BTreeSet<String>) -> BTreeSet<String> {
    let selected = normalize_selected(selected);
    let mut out = BTreeSet::new();
    for item in all_items() {
        if item.name != LSD_WITH_CONFIG && selected.contains(item.name) && item_installed(item) {
            out.insert(item.name.to_string());
        }
    }
    out
}

/// Number of known packages currently installed, for the Setup summary line.
#[allow(dead_code)]
pub fn installed_count(selected: &BTreeSet<String>) -> usize {
    let selected = normalize_selected(selected);
    all_items()
        .iter()
        .filter(|i| i.name != LSD_WITH_CONFIG && selected.contains(i.name) && item_installed(i))
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_packages_all_belong_to_a_group() {
        let defaults = default_packages_csv();
        for name in defaults.split(',') {
            assert!(is_known(name), "{} missing from checklist", name);
        }
        assert_eq!(parse_selected(defaults).len(), 21);
        let selected = parse_selected(defaults);
        for name in ["bash-completion", "nano", "lsd"] {
            assert!(selected.contains(name), "{name} must be a default");
        }
        let flagged: BTreeSet<String> = all_items()
            .into_iter()
            .filter(|i| i.default)
            .map(|i| stored_package_name(i.name).to_string())
            .collect();
        assert_eq!(flagged, selected);
        // The compiled Settings default matches the flagged list.
        assert_eq!(
            parse_selected(&crate::config::Settings::default().packages),
            flagged
        );
    }

    #[test]
    fn lsd_is_a_known_checklist_item() {
        let package = all_items()
            .into_iter()
            .find(|item| item.name == "lsd")
            .expect("lsd missing from the package checklist");
        assert_eq!(package.binary, "lsd");
        assert_eq!(package.label, "lsd (package only)");
        assert!(!package.default);
        assert!(is_known("lsd"));
        assert_eq!(item_display_name(package), "lsd");

        let configured = all_items()
            .into_iter()
            .find(|item| item.name == LSD_WITH_CONFIG)
            .expect("configured lsd missing from the package checklist");
        assert_eq!(configured.binary, "lsd");
        assert!(configured.default);
        assert!(is_known(LSD_WITH_CONFIG));
        assert_eq!(item_display_name(configured), "lsd + default config");

        let defaults = parse_selected(default_packages_csv());
        assert!(defaults.contains("lsd"));
        assert!(!defaults.contains(LSD_WITH_CONFIG));
        assert!(parse_selected("curl,lsd").contains("lsd"));
    }

    #[test]
    fn virtual_lsd_choice_normalizes_to_the_real_package() {
        assert_eq!(stored_package_name(LSD_WITH_CONFIG), "lsd");
        assert_eq!(stored_package_name("curl"), "curl");
        let selected = parse_selected("curl,lsd+config,custom-tool");
        assert_eq!(
            normalize_selected(&selected),
            parse_selected("curl,lsd,custom-tool")
        );
        let csv = sync_to_csv(&selected, "curl,lsd+config,custom-tool");
        assert!(!csv.split(',').any(|name| name == LSD_WITH_CONFIG));
        assert_eq!(csv.split(',').filter(|name| *name == "lsd").count(), 1);
        assert!(csv.split(',').any(|name| name == "custom-tool"));
    }

    #[test]
    fn lsd_group_all_selected_uses_only_the_configured_choice() {
        let group = GROUPS
            .iter()
            .find(|group| group.title == "Shell & Editors")
            .expect("Shell & Editors group missing");
        let mut selected: BTreeSet<String> = group
            .items
            .iter()
            .map(|item| item.name.to_string())
            .collect();
        assert_eq!(group.selected_count(&selected), group.items.len() - 1);
        assert!(!group.all_selected(&selected));

        selected.remove("lsd");
        assert!(group.all_selected(&selected));
        selected.remove("nano");
        assert!(!group.all_selected(&selected));

        selected.insert("nano".into());
        selected.remove(LSD_WITH_CONFIG);
        selected.insert("lsd".into());
        assert!(!group.all_selected(&selected));
    }

    #[test]
    fn lsd_with_config_requires_binary_and_canonical_config() {
        assert!(lsd_with_config_installed(true, true));
        assert!(!lsd_with_config_installed(true, false));
        assert!(!lsd_with_config_installed(false, true));
        assert!(!lsd_with_config_installed(false, false));
    }

    #[test]
    fn server_feature_tools_group_is_opt_in() {
        let group = GROUPS
            .iter()
            .find(|g| g.title == "Server & Feature Tools")
            .expect("Server & Feature Tools group missing");
        let expected = [
            ("wireguard-tools", "wg", "WireGuard VPN tools (VPN menu)"),
            (
                "certbot",
                "certbot",
                "Let's Encrypt TLS client (Certs menu)",
            ),
            (
                "fail2ban",
                "fail2ban-client",
                "Intrusion prevention (Fail2ban menu)",
            ),
            (
                "tuned",
                "tuned-adm",
                "Performance tuning daemon (Kernel menu)",
            ),
            (
                "smartmontools",
                "smartctl",
                "Disk SMART diagnostics (Storage/Hardware)",
            ),
            ("gh", "gh", "GitHub CLI (official repo)"),
        ];
        assert_eq!(group.items.len(), expected.len());
        for (name, binary, label) in expected {
            let item = group
                .items
                .iter()
                .find(|i| i.name == name)
                .unwrap_or_else(|| panic!("{name} missing from server tools"));
            assert_eq!(item.binary, binary, "{name}");
            assert_eq!(item.label, label, "{name}");
            assert!(!item.default, "{name} must be opt-in");
            assert!(is_known(name));
        }
        // Optional tools are not part of TEMPER_PACKAGES defaults.
        let defaults = parse_selected(default_packages_csv());
        for name in [
            "wireguard-tools",
            "certbot",
            "fail2ban",
            "tuned",
            "smartmontools",
            "gh",
        ] {
            assert!(!defaults.contains(name), "{name} must not be default");
        }
    }

    #[test]
    fn ca_certificates_detects_debian_and_rhel_layouts() {
        assert!(ca_certificates_installed(true, false, false, false));
        assert!(ca_certificates_installed(false, true, false, false));
        assert!(ca_certificates_installed(false, false, true, false));
        assert!(ca_certificates_installed(false, false, false, true));
        assert!(!ca_certificates_installed(false, false, false, false));
        let item = all_items()
            .into_iter()
            .find(|i| i.name == "ca-certificates")
            .expect("ca-certificates missing");
        assert_eq!(item.binary, "update-ca-certificates");
        // Detection must never panic and must agree with the pure predicate
        // for the current host layout.
        let live = ca_certificates_installed(
            have("update-ca-certificates"),
            have("update-ca-trust"),
            Path::new("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem").exists(),
            Path::new("/etc/ssl/certs/ca-certificates.crt").exists(),
        );
        assert_eq!(item_installed(item), live);
    }

    #[test]
    fn bash_completion_installed_checks_shell_hooks() {
        assert!(bash_completion_installed(true, false));
        assert!(bash_completion_installed(false, true));
        assert!(!bash_completion_installed(false, false));
    }

    #[test]
    fn bash_completion_is_a_default_checklist_item() {
        let item = all_items()
            .into_iter()
            .find(|i| i.name == "bash-completion")
            .expect("bash-completion missing from the package checklist");
        assert!(item.default);
        assert!(is_known("bash-completion"));
        assert!(parse_selected(default_packages_csv()).contains("bash-completion"));
    }

    #[test]
    fn checklist_roundtrips_and_preserves_custom_entries() {
        let original = "custom-tool,curl,jq";
        let mut selected = parse_selected(original);
        assert!(selected.contains("curl"));
        assert!(selected.contains("jq"));
        assert!(selected.contains("custom-tool"));
        // add vim, drop jq
        selected.insert("vim".into());
        selected.remove("jq");
        let csv = sync_to_csv(&selected, original);
        assert!(csv.contains("curl"));
        assert!(csv.contains("vim"));
        assert!(csv.contains("custom-tool"));
        assert!(!csv.contains("jq"));
        // a second roundtrip is stable
        let again = sync_to_csv(&parse_selected(&csv), &csv);
        assert_eq!(csv, again);
    }

    #[test]
    fn known_order_is_stable_and_groups_are_distinct() {
        let mut names = BTreeSet::new();
        for g in GROUPS {
            assert!(!g.items.is_empty());
            for i in g.items {
                assert!(names.insert(i.name), "duplicate package {}", i.name);
                assert!(!i.binary.is_empty());
            }
        }
    }

    #[test]
    fn removing_everything_yields_empty_string() {
        let selected = BTreeSet::new();
        assert_eq!(sync_to_csv(&selected, "curl,jq,weird"), "");
    }
}
