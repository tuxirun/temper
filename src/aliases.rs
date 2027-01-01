// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::config::Settings;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltinAlias {
    pub id: &'static str,
    pub names: &'static str,
    pub label: &'static str,
    pub preview: &'static str,
    pub default: bool,
}

pub const BUILTIN_ALIASES: &[BuiltinAlias] = &[
    BuiltinAlias {
        id: "sudo",
        names: "sudo",
        label: "Expand aliases after sudo",
        preview: "alias sudo='sudo '",
        default: true,
    },
    BuiltinAlias {
        id: "ls",
        names: "ls, l, la, lt",
        label: "List files (lsd with config if present, else ls)",
        preview: "lsd / ls --color=auto shortcuts",
        default: true,
    },
    BuiltinAlias {
        id: "ports",
        names: "ports",
        label: "List listening TCP/UDP ports",
        preview: "ss -tupln (or netstat -tupln)",
        default: true,
    },
    BuiltinAlias {
        id: "update",
        names: "update",
        label: "Upgrade & autoremove system packages",
        preview: "apt / dnf upgrade -y && autoremove -y",
        default: true,
    },
    BuiltinAlias {
        id: "ipp",
        names: "ipp",
        label: "Show public IP address (HTTPS)",
        preview: "curl -fsS https://ipinfo.io/ip",
        default: true,
    },
    BuiltinAlias {
        id: "firewall",
        names: "fw / fwd*",
        label: "UFW / firewalld quick shortcuts",
        preview: "fw, fwreload / fwd, fwdreload, fwdstatus",
        default: true,
    },
    BuiltinAlias {
        id: "proxy",
        names: "proxy",
        label: "Run commands via proxychains",
        preview: "proxychains4 (when installed)",
        default: true,
    },
];

pub fn default_enabled_csv() -> &'static str {
    "sudo,ls,ports,update,ipp,firewall,proxy"
}

pub fn parse_enabled(raw: &str) -> BTreeSet<String> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|id| BUILTIN_ALIASES.iter().any(|item| item.id == *id))
        .map(str::to_string)
        .collect()
}

pub fn format_enabled(ids: &BTreeSet<String>) -> String {
    BUILTIN_ALIASES
        .iter()
        .filter(|item| ids.contains(item.id))
        .map(|item| item.id)
        .collect::<Vec<_>>()
        .join(",")
}

pub fn validate_alias_name(name: &str) -> Result<(), String> {
    const SHELL_KEYWORDS: &[&str] = &[
        "!", "{", "}", "case", "do", "done", "elif", "else", "esac", "fi", "for", "function", "if",
        "in", "select", "then", "time", "until", "while",
    ];
    if name.is_empty() {
        return Err("Alias name cannot be empty".into());
    }
    if name.chars().count() > 48 {
        return Err("Alias name cannot exceed 48 characters".into());
    }
    if !name.is_ascii() {
        return Err("Alias name must contain only ASCII characters".into());
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err("Alias name cannot be empty".into());
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(
            "Alias name must match [A-Za-z_][A-Za-z0-9_.-]* (no whitespace or quotes)".into(),
        );
    }
    if SHELL_KEYWORDS.contains(&name) {
        return Err(format!("Alias name '{}' is a shell keyword", name));
    }
    Ok(())
}

pub fn validate_alias_command(cmd: &str) -> Result<(), String> {
    if cmd.trim().is_empty() {
        return Err("Alias command cannot be empty".into());
    }
    if cmd.contains(['\n', '\r', '\0']) {
        return Err("Alias command must be a single line without NUL bytes".into());
    }
    Ok(())
}

/// Custom aliases use one validated `name=command` entry per line. Commands are
/// single-line by contract, so spaces, quotes, `&&`, `;` and additional `=`
/// characters survive unchanged. TOML and the existing export formats preserve
/// the newlines as an ordinary settings string.
pub fn parse_custom_aliases(raw: &str) -> Vec<(String, String)> {
    raw.lines()
        .filter_map(|line| {
            let (name, command) = line.split_once('=')?;
            let name = name.trim();
            if validate_alias_name(name).is_ok() && validate_alias_command(command).is_ok() {
                Some((name.to_string(), command.to_string()))
            } else {
                None
            }
        })
        .collect()
}

pub fn format_custom_aliases(items: &[(String, String)]) -> String {
    let mut out = String::new();
    for (name, command) in items {
        if validate_alias_name(name).is_ok() && validate_alias_command(command).is_ok() {
            out.push_str(name);
            out.push('=');
            out.push_str(command);
            out.push('\n');
        }
    }
    out
}

fn posix_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn push_custom_aliases(out: &mut String, custom: &[(String, String)]) {
    let valid: Vec<&(String, String)> = custom
        .iter()
        .filter(|(name, command)| {
            validate_alias_name(name).is_ok() && validate_alias_command(command).is_ok()
        })
        .collect();
    if valid.is_empty() {
        return;
    }
    out.push_str("\n# Custom aliases.\n");
    for (name, command) in valid {
        out.push_str(&format!("alias {}={}\n", name, posix_single_quote(command)));
    }
}

pub fn render_aliases_script(enabled: &BTreeSet<String>, custom: &[(String, String)]) -> String {
    let mut out = String::from(
        "# Managed by temper - global shell aliases (bash & zsh compatible).\n\
# Every alias is guarded so it only exists when its command is available.\n\
# SPDX-License-Identifier: AGPL-3.0-or-later\n",
    );
    let needs_sudo = ["ports", "update", "firewall"]
        .iter()
        .any(|id| enabled.contains(*id));
    if needs_sudo {
        out.push_str(
            "\n# Only prefix privileged commands when we are not root and sudo exists.\n\
_temper_sudo=\"\"\n\
if [ \"$(id -u)\" -ne 0 ] && command -v sudo >/dev/null 2>&1; then\n\
    _temper_sudo=\"sudo \"\n\
fi\n",
        );
    }
    if enabled.contains("sudo") {
        out.push_str(
            "\nif command -v sudo >/dev/null 2>&1; then\n\
    alias sudo='sudo '\n\
fi\n",
        );
    }
    if enabled.contains("ls") {
        out.push_str(
            "\nif command -v lsd >/dev/null 2>&1; then\n\
    if [ -r /etc/lsd/config.yaml ]; then\n\
        alias ls='lsd --config-file /etc/lsd/config.yaml'\n\
    else\n\
        alias ls='lsd --color=auto'\n\
    fi\n\
    alias l='ls -l'\n\
    alias la='ls -la'\n\
    alias lt='ls --tree'\n\
else\n\
    alias ls='ls --color=auto'\n\
    alias l='ls -l'\n\
    alias la='ls -la'\n\
    alias lt='ls -ltr'\n\
fi\n",
        );
    }
    if enabled.contains("ports") {
        out.push_str(
            "\nif command -v ss >/dev/null 2>&1; then\n\
    alias ports=\"${_temper_sudo}ss -tupln\"\n\
elif command -v netstat >/dev/null 2>&1; then\n\
    alias ports=\"${_temper_sudo}netstat -tupln\"\n\
fi\n",
        );
    }
    if enabled.contains("update") {
        out.push_str(
            "\nif command -v apt-get >/dev/null 2>&1; then\n\
    alias update=\"${_temper_sudo}apt update && ${_temper_sudo}apt full-upgrade -y && ${_temper_sudo}apt autoremove -y && ${_temper_sudo}apt clean -y\"\n\
elif command -v dnf >/dev/null 2>&1; then\n\
    alias update=\"${_temper_sudo}dnf upgrade -y && ${_temper_sudo}dnf autoremove -y && ${_temper_sudo}dnf clean all\"\n\
fi\n",
        );
    }
    if enabled.contains("ipp") {
        out.push_str(
            "\nif command -v curl >/dev/null 2>&1; then\n\
    alias ipp='curl -fsS https://ipinfo.io/ip'\n\
fi\n",
        );
    }
    if enabled.contains("firewall") {
        out.push_str(
            "\nif command -v firewall-cmd >/dev/null 2>&1; then\n\
    alias fwd=\"${_temper_sudo}firewall-cmd --list-all\"\n\
    alias fwdstart=\"${_temper_sudo}systemctl restart firewalld\"\n\
    alias fwdstop=\"${_temper_sudo}systemctl stop firewalld\"\n\
    alias fwdstatus=\"${_temper_sudo}systemctl status firewalld\"\n\
    alias fwdreload=\"${_temper_sudo}firewall-cmd --reload\"\n\
fi\n\
\n\
if command -v ufw >/dev/null 2>&1; then\n\
    alias fw=\"${_temper_sudo}ufw status verbose\"\n\
    alias fwreload=\"${_temper_sudo}ufw reload\"\n\
fi\n",
        );
    }
    if enabled.contains("proxy") {
        out.push_str(
            "\nif command -v proxychains4 >/dev/null 2>&1; then\n\
    alias proxy='proxychains4'\n\
elif command -v proxychains >/dev/null 2>&1; then\n\
    alias proxy='proxychains'\n\
fi\n",
        );
    }
    if needs_sudo {
        out.push_str("\nunset _temper_sudo\n");
    }
    push_custom_aliases(&mut out, custom);
    out
}

pub fn render_aliases_script_for_settings(settings: &Settings) -> String {
    render_aliases_script(
        &parse_enabled(&settings.aliases_enabled),
        &parse_custom_aliases(&settings.aliases_custom),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_catalog_order_are_stable() {
        let enabled = parse_enabled(default_enabled_csv());
        assert_eq!(enabled.len(), BUILTIN_ALIASES.len());
        assert!(BUILTIN_ALIASES.iter().all(|item| item.default));
        assert_eq!(format_enabled(&enabled), default_enabled_csv());
        let selective = parse_enabled("proxy,unknown,sudo,proxy,ls");
        assert_eq!(format_enabled(&selective), "sudo,ls,proxy");
        let script = render_aliases_script(&enabled, &[]);
        for line in [
            "alias sudo='sudo '",
            "alias ports=\"${_temper_sudo}ss -tupln\"",
            "alias update=",
            "alias ipp='curl -fsS https://ipinfo.io/ip'",
            "alias fwd=",
            "alias proxy='proxychains4'",
            "unset _temper_sudo",
        ] {
            assert!(script.contains(line), "missing {line}:\n{script}");
        }
        assert!(!script.contains("curl ip-api.com"));
    }

    #[test]
    fn selective_toggles_omit_disabled_blocks() {
        let mut enabled = parse_enabled(default_enabled_csv());
        enabled.remove("update");
        enabled.remove("ipp");
        let script = render_aliases_script(&enabled, &[]);
        assert!(!script.contains("alias update="));
        assert!(!script.contains("alias ipp="));
        assert!(!script.contains("ipinfo.io"));
        assert!(script.contains("alias ports="));
        assert!(script.contains("alias sudo='sudo '"));
    }

    #[test]
    fn custom_aliases_roundtrip_and_use_posix_single_quote_escaping() {
        let custom = vec![
            (
                "myalias".to_string(),
                "ls -la && echo 'ok'; printf \"%s\" \"a b\"".to_string(),
            ),
            ("equals".to_string(), "printf '%s' 'left=right'".to_string()),
        ];
        let encoded = format_custom_aliases(&custom);
        assert_eq!(parse_custom_aliases(&encoded), custom);
        let script = render_aliases_script(&BTreeSet::new(), &custom);
        assert!(script.contains(r#"alias myalias='ls -la && echo '\''ok'\''; printf "%s" "a b"'"#));
        assert!(script.contains(r#"alias equals='printf '\''%s'\'' '\''left=right'\'''"#));
        assert!(!script.contains("_temper_sudo"));

        let settings = Settings {
            aliases_custom: encoded,
            ..Settings::default()
        };
        let toml = settings.to_state_toml();
        let mut restored = Settings::default();
        restored.load_toml(&toml).expect("settings TOML round-trip");
        assert_eq!(restored.aliases_custom, settings.aliases_custom);
        assert_eq!(parse_custom_aliases(&restored.aliases_custom), custom);
    }

    #[test]
    fn validation_rejects_unsafe_names_and_multiline_commands() {
        for valid in ["ll", "_local", "my.alias", "my-alias", "Alias2"] {
            validate_alias_name(valid).expect(valid);
        }
        for invalid in [
            "",
            "2ls",
            "has space",
            "has'quote",
            "has\"quote",
            "if",
            "while",
            "é",
            "a/b",
        ] {
            assert!(validate_alias_name(invalid).is_err(), "accepted {invalid}");
        }
        assert!(validate_alias_name(&"a".repeat(49)).is_err());
        validate_alias_command("ls -la && echo 'ok'; date").unwrap();
        for invalid in ["", "   ", "echo one\necho two", "echo\rtrue", "echo\0bad"] {
            assert!(
                validate_alias_command(invalid).is_err(),
                "accepted command {invalid:?}"
            );
        }
    }

    #[test]
    fn empty_selection_emits_no_builtin_or_sudo_helper() {
        let script = render_aliases_script(&BTreeSet::new(), &[]);
        assert!(!script
            .lines()
            .any(|line| line.trim_start().starts_with("alias ")));
        assert!(!script.contains("_temper_sudo"));
        assert!(!script.contains("unset _temper_sudo"));
    }
}
