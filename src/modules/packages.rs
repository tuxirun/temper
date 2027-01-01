// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::config::{is_truthy, Settings};
use crate::sys::http;
use crate::sys::pkg::{
    pkg_install_missing, pkg_install_optional, pkg_is_installed, pm_install, pm_refresh_force,
    pm_refresh_once,
};
use crate::sys::{sh_single_quote, Ctx};
use anyhow::{anyhow, bail, Result};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const LSD_CONFIG_CANONICAL: &str = "/etc/lsd/config.yaml";
pub const LSD_CONFIG_CONTENT: &str = include_str!("templates/lsd-config.yaml");
pub const ALIASES_CONTENT: &str = include_str!("templates/aliases.sh");
pub const COMPLETION_PROFILE_PATH: &str = "/etc/profile.d/99-temper-completion.sh";
pub const TEMPER_COMPLETION_PATH: &str = "/usr/share/bash-completion/completions/temper";

/// Interactive bash shells load `bash_completion` early, before `_init_completion`
/// helper usage; keep it idempotent, POSIX-sh safe and safe when the package is absent.
pub const COMPLETION_PROFILE_SCRIPT: &str = r#"# Managed by temper - load bash-completion for interactive bash shells
if [ -n "${BASH_VERSION:-}" ]; then
    case "$-" in
        *i*)
            if ! type _init_completion >/dev/null 2>&1; then
                if [ -r /usr/share/bash-completion/bash_completion ]; then
                    . /usr/share/bash-completion/bash_completion
                elif [ -r /etc/bash_completion ]; then
                    . /etc/bash_completion
                fi
            fi
            ;;
    esac
fi
"#;

/// Tab-completion for the temper CLI flags declared in `src/cli.rs`.
pub const TEMPER_COMPLETION_SCRIPT: &str = r#"# bash completion for temper
_temper_complete() {
    local cur prev opts
    if declare -F _init_completion >/dev/null 2>&1; then
        _init_completion || return
    else
        cur="${COMP_WORDS[COMP_CWORD]}"
        prev="${COMP_WORDS[COMP_CWORD-1]}"
    fi
    opts="--help --version -y -v --dry-run --unattended --yes --non-interactive --config --config-b64 --no-state --reset-state --health --audit --uninstall --purge-packages --update --install --verbose --export-json --export-env --export-b64 --proxy-on --proxy-off --confirm-ssh --check-update --cleanup"
    case "$prev" in
        --config)
            if declare -F _filedir >/dev/null 2>&1; then
                _filedir
            else
                COMPREPLY=( $(compgen -f -- "$cur") )
            fi
            return 0
            ;;
        --uninstall)
            COMPREPLY=( $(compgen -W "all proxy system packages memory tuned systemd ssh security containers" -- "$cur") )
            return 0
            ;;
        --config-b64)
            COMPREPLY=()
            return 0
            ;;
    esac
    if [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
        return 0
    fi
    COMPREPLY=( $(compgen -f -- "$cur") )
}
complete -F _temper_complete temper
"#;

/// Install the `bash-completion` package and deploy the temper completion hooks.
fn configure_bash_completion(ctx: &mut Ctx) -> Result<()> {
    if !is_truthy(&ctx.settings.bash_completion) {
        return Ok(());
    }
    if !ctx.dry_run {
        let _ = pkg_install_optional(ctx, &["bash-completion".to_string()]);
    } else {
        ctx.log
            .info("[dry-run] would install bash-completion if missing");
    }
    ctx.write_config_file(COMPLETION_PROFILE_PATH, 0o644, COMPLETION_PROFILE_SCRIPT);
    ctx.write_config_file(TEMPER_COMPLETION_PATH, 0o644, TEMPER_COMPLETION_SCRIPT);
    ctx.log.info(&format!(
        "Bash completion configured ({} and {})",
        COMPLETION_PROFILE_PATH, TEMPER_COMPLETION_PATH
    ));
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    d.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Essential and optional package lists for the batch install. `lsd` and
/// `gh` are excluded from both because `install_lsd()` and `install_gh_cli()`
/// own their native-or-official-repository installation (a missing native
/// package must not fail the whole batch).
pub fn essential_package_lists(settings: &Settings) -> (Vec<String>, Vec<String>) {
    let mut required: Vec<String> = Vec::new();
    let mut optional: Vec<String> = Vec::new();
    for item in
        crate::pkglist::normalize_selected(&crate::pkglist::parse_selected(&settings.packages))
    {
        if item == "lsd" || item == "gh" {
            continue;
        }
        if item == "btop" {
            optional.push(item);
        } else {
            required.push(item);
        }
    }
    for item in settings.extra_packages.replace(',', " ").split_whitespace() {
        let item = crate::pkglist::stored_package_name(item.trim());
        if item.is_empty() || item == "lsd" || item == "gh" {
            continue;
        }
        required.push(item.to_string());
    }
    (required, optional)
}

/// Whether `gh` was requested through the package checklist or extra packages.
pub fn gh_requested(ctx: &Ctx) -> bool {
    let selected = crate::pkglist::parse_selected(&ctx.settings.packages);
    let in_extra = ctx
        .settings
        .extra_packages
        .split(|c: char| c == ',' || c.is_whitespace())
        .any(|token| token.trim() == "gh");
    selected.contains("gh") || in_extra
}

pub const GH_APT_KEYRING_PATH: &str = "/etc/apt/keyrings/githubcli-archive-keyring.gpg";
pub const GH_APT_KEY_URL: &str = "https://cli.github.com/packages/githubcli-archive-keyring.gpg";
pub const GH_APT_SOURCE_PATH: &str = "/etc/apt/sources.list.d/github-cli.list";
pub const GH_APT_REPO_URL: &str = "https://cli.github.com/packages";
pub const GH_RPM_REPO_URL: &str = "https://cli.github.com/packages/rpm/gh-cli.repo";
pub const GH_RPM_REPO_PATH: &str = "/etc/yum.repos.d/gh-cli.repo";

fn gh_apt_source_line(arch: &str) -> String {
    let arch_part = match arch {
        "amd64" | "arm64" => format!("arch={},", arch),
        _ => String::new(),
    };
    format!(
        "deb [{}signed-by={}] {} stable main\n",
        arch_part, GH_APT_KEYRING_PATH, GH_APT_REPO_URL
    )
}

/// Configure the official GitHub CLI repository and install `gh` through the
/// system package manager. Never downloads raw binary releases.
pub fn install_gh_cli(ctx: &mut Ctx) -> Result<()> {
    if crate::sys::cmd::have("gh") {
        ctx.log.ok("GitHub CLI (gh) already installed");
        return Ok(());
    }
    if ctx.dry_run {
        ctx.log
            .info("[dry-run] would configure the official GitHub CLI repository and install gh");
        return Ok(());
    }
    ctx.log
        .info("Installing GitHub CLI (gh) from the official repository");
    if ctx.env.os_family == "debian" {
        let key = http::download_bytes(GH_APT_KEY_URL, None)
            .map_err(|e| anyhow!("Could not download the GitHub CLI repository key: {}", e))?;
        let keyring = Path::new(GH_APT_KEYRING_PATH);
        if let Some(parent) = keyring.parent() {
            fs::create_dir_all(parent)?;
        }
        let existed = keyring.exists();
        fs::write(keyring, &key)?;
        crate::sys::files::set_mode(keyring, 0o644)?;
        let _ = crate::sys::files::selinux_relabel(keyring);
        if !existed {
            ctx.record_created_path(GH_APT_KEYRING_PATH);
        }
        ctx.write_config_file(
            GH_APT_SOURCE_PATH,
            0o644,
            &gh_apt_source_line(&ctx.env.arch),
        );
        pm_refresh_force(ctx)?;
    } else {
        let added = ctx.run_cmd(
            "Add official GitHub CLI repository",
            &["dnf", "config-manager", "--add-repo", GH_RPM_REPO_URL],
        );
        if added.is_err() {
            ctx.log
                .warn("dnf config-manager --add-repo failed; writing gh-cli.repo directly");
            let repo_text = http::get_text(GH_RPM_REPO_URL, None)
                .map_err(|e| anyhow!("Could not download the GitHub CLI repository file: {}", e))?;
            ctx.write_config_file(GH_RPM_REPO_PATH, 0o644, &repo_text);
        }
        pm_refresh_force(ctx)?;
    }
    pm_install(ctx, &["gh".to_string()])?;
    if !crate::sys::cmd::have("gh") {
        bail!("gh package installed but binary not found on PATH");
    }
    ctx.log
        .ok("Installed GitHub CLI (gh) from the official repository");
    Ok(())
}

fn install_essentials(ctx: &mut Ctx) -> Result<()> {
    if pm_refresh_once(ctx).is_err() {
        return Err(anyhow!("package metadata refresh failed"));
    }
    if ctx.env.supports_epel()
        && is_truthy(&ctx.settings.epel_on_rhel)
        && !pkg_is_installed(ctx, "epel-release")
    {
        match pm_install(ctx, &["epel-release".to_string()]) {
            Ok(()) => {
                if let Err(e) = pm_refresh_force(ctx) {
                    ctx.log.warn(&format!(
                        "EPEL repository metadata refresh failed: {} (continuing)",
                        e
                    ));
                }
            }
            Err(e) => {
                ctx.log.warn(&format!(
                    "Could not install epel-release: {} (continuing)",
                    e
                ));
            }
        }
    }
    let (required, optional) = essential_package_lists(&ctx.settings);
    if !required.is_empty() {
        if let Err(e) = pkg_install_missing(ctx, &required) {
            ctx.log.warn(&format!(
                "Some essential packages could not be installed: {} (continuing)",
                e
            ));
        }
    }
    if !optional.is_empty() {
        let _ = pkg_install_optional(ctx, &optional);
    }
    ctx.log.ok("Essential package installation complete");
    Ok(())
}

fn lsd_supports_shared_config(ctx: &Ctx) -> bool {
    let tmp = ctx.tmpdir.join(format!("lsdcheck.{}", std::process::id()));
    let _ = fs::write(&tmp, LSD_CONFIG_CONTENT);
    let ok = Command::new("lsd")
        .arg("--config-file")
        .arg(&tmp)
        .arg("--color=never")
        .arg("-l")
        .arg("/")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let _ = fs::remove_file(&tmp);
    ok
}

fn find_file_named(dir: &Path, name: &str) -> Option<PathBuf> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().and_then(|s| s.to_str()) == Some(name) {
                return Some(p);
            }
        }
    }
    None
}

fn install_lsd_from_github(ctx: &mut Ctx, tag: &str) -> Result<()> {
    let arch_name = match ctx.env.arch.as_str() {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        other => {
            ctx.log.error(&format!(
                "Unsupported architecture for lsd release binary: {}",
                other
            ));
            bail!("unsupported arch");
        }
    };
    if ctx.dry_run {
        ctx.log.info(&format!(
            "[dry-run] would download the official lsd release binary ({}) and verify its SHA-256 digest",
            arch_name
        ));
        return Ok(());
    }
    let mut tag = tag.trim().to_string();
    if tag.is_empty() || tag == "latest" {
        tag = http::resolve_latest_tag("lsd-rs/lsd", None).inspect_err(|_| {
            ctx.log
                .error("Could not resolve the latest lsd release tag");
        })?;
    }
    let asset = format!("lsd-{}-{}-unknown-linux-gnu.tar.gz", tag, arch_name);
    let release_url = format!(
        "https://github.com/lsd-rs/lsd/releases/download/{}/{}",
        tag, asset
    );
    let api_url = format!(
        "https://api.github.com/repos/lsd-rs/lsd/releases/tags/{}",
        tag
    );
    let tmpdir = ctx.tmpdir.join(format!("lsd.{}", std::process::id()));
    let _ = fs::create_dir_all(&tmpdir);
    let tarball_bytes = match http::download_bytes(&release_url, None) {
        Ok(b) => b,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmpdir);
            return Err(e);
        }
    };
    let api_body = match http::get_text(&api_url, None) {
        Ok(s) => s,
        Err(e) => {
            ctx.log
                .error("Could not fetch lsd release metadata for checksum verification");
            let _ = fs::remove_dir_all(&tmpdir);
            return Err(e);
        }
    };
    let json: serde_json::Value =
        serde_json::from_str(&api_body).unwrap_or(serde_json::Value::Null);
    let digest = json
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|item| item.get("name").and_then(|n| n.as_str()) == Some(asset.as_str()))
                .and_then(|item| item.get("digest").and_then(|d| d.as_str()))
        })
        .unwrap_or("")
        .to_string();
    let expected = digest.strip_prefix("sha256:").unwrap_or("");
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        ctx.log.error(&format!(
            "No SHA-256 digest published for {}; refusing unverified install",
            asset
        ));
        let _ = fs::remove_dir_all(&tmpdir);
        bail!("missing sha256 digest");
    }
    let actual = sha256_hex(&tarball_bytes);
    if !expected.eq_ignore_ascii_case(&actual) {
        ctx.log.error(&format!(
            "Checksum mismatch for {} (expected {}, got {})",
            asset, expected, actual
        ));
        let _ = fs::remove_dir_all(&tmpdir);
        bail!("checksum mismatch");
    }
    ctx.log
        .ok(&format!("Verified lsd {} SHA-256 checksum", tag));
    let archive_path = tmpdir.join(&asset);
    fs::write(&archive_path, &tarball_bytes)?;
    let file = fs::File::open(&archive_path)?;
    let mut ar = tar::Archive::new(GzDecoder::new(file));
    if ar.unpack(&tmpdir).is_err() {
        ctx.log.error(&format!("Failed to extract {}", asset));
        let _ = fs::remove_dir_all(&tmpdir);
        bail!("extract failed");
    }
    let expected_bin = tmpdir
        .join(format!("lsd-{}-{}-unknown-linux-gnu", tag, arch_name))
        .join("lsd");
    let bin = if expected_bin.is_file() {
        Some(expected_bin)
    } else {
        find_file_named(&tmpdir, "lsd")
    };
    let Some(bin) = bin else {
        ctx.log
            .error(&format!("lsd binary not found inside {}", asset));
        let _ = fs::remove_dir_all(&tmpdir);
        bail!("lsd binary missing");
    };
    let dest = Path::new("/usr/local/bin/lsd");
    if let Some(parent) = dest.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let lsd_existed = dest.exists();
    fs::copy(&bin, dest)?;
    crate::sys::files::set_mode(dest, 0o755)?;
    if !lsd_existed {
        ctx.record_created_path("/usr/local/bin/lsd");
    }
    let _ = crate::sys::files::selinux_relabel(dest);
    let _ = fs::remove_dir_all(&tmpdir);
    ctx.log
        .ok(&format!("Installed lsd {} to /usr/local/bin/lsd", tag));
    Ok(())
}

/// lsd is requested through the package checklist, with the legacy
/// TEMPER_INSTALL_LSD flag still honoured for older configs/presets.
fn lsd_requested(ctx: &Ctx) -> bool {
    let selected =
        crate::pkglist::normalize_selected(&crate::pkglist::parse_selected(&ctx.settings.packages));
    let in_extra = ctx
        .settings
        .extra_packages
        .split(|c: char| c == ',' || c.is_whitespace())
        .any(|token| crate::pkglist::stored_package_name(token.trim()) == "lsd");
    selected.contains("lsd") || in_extra || is_truthy(&ctx.settings.install_lsd)
}

fn lsd_config_requested(ctx: &Ctx) -> bool {
    lsd_requested(ctx) && is_truthy(&ctx.settings.lsd_custom_config)
}

fn install_lsd(ctx: &mut Ctx) -> Result<()> {
    if crate::sys::cmd::have("lsd") {
        let ver = Command::new("lsd")
            .arg("--version")
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .unwrap_or_default();
        if !is_truthy(&ctx.settings.lsd_custom_config) || lsd_supports_shared_config(ctx) {
            ctx.log.ok(&format!("lsd already installed: {}", ver));
            return Ok(());
        }
        ctx.log.warn(&format!(
            "Installed lsd ({}) cannot parse the shared config; installing the official SHA-256-verified release binary in /usr/local/bin instead",
            ver
        ));
        let version = ctx.settings.lsd_version.clone();
        return install_lsd_from_github(ctx, &version);
    }
    if ctx.dry_run {
        ctx.log.info(
            "[dry-run] would install lsd (native package if available, otherwise verified official GitHub release binary)",
        );
        return Ok(());
    }
    ctx.log.info("Installing lsd");
    let native = pm_refresh_once(ctx).is_ok()
        && pm_install(ctx, &["lsd".to_string()]).is_ok()
        && crate::sys::cmd::have("lsd");
    if native {
        if !is_truthy(&ctx.settings.lsd_custom_config) || lsd_supports_shared_config(ctx) {
            ctx.log.ok("Installed lsd from native repositories");
            return Ok(());
        }
        let ver = Command::new("lsd")
            .arg("--version")
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .unwrap_or_default();
        ctx.log.warn(&format!(
            "Native lsd ({}) cannot parse the shared config; installing the official release binary in /usr/local/bin instead",
            ver
        ));
    } else {
        ctx.log.warn(
            "lsd is not available from native repositories; falling back to official GitHub release",
        );
    }
    let version = ctx.settings.lsd_version.clone();
    install_lsd_from_github(ctx, &version)
}

fn lchown(path: &Path, user: &str) {
    let Ok(cuser) = std::ffi::CString::new(user) else {
        return;
    };
    let pwd = unsafe { libc::getpwnam(cuser.as_ptr()) };
    if pwd.is_null() {
        return;
    }
    let uid = unsafe { (*pwd).pw_uid };
    let gid = unsafe { (*pwd).pw_gid };
    if let Ok(cpath) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
        unsafe {
            libc::lchown(cpath.as_ptr(), uid, gid);
        }
    }
}

fn lsd_ensure_user_symlink(ctx: &mut Ctx, user: &str, home: &str) {
    let cfgdir = format!("{}/.config", home);
    let dir = format!("{}/lsd", cfgdir);
    let link = format!("{}/config.yaml", dir);
    let canonical = LSD_CONFIG_CANONICAL;
    let link_path = Path::new(&link);
    if let Ok(target) = fs::read_link(link_path) {
        if target == Path::new(canonical) {
            if !ctx.dry_run {
                lchown(link_path, user);
            }
            return;
        }
    }
    if ctx.dry_run {
        ctx.log.info(&format!(
            "[dry-run] would link {} -> {} (owner {})",
            link, canonical, user
        ));
        return;
    }
    if Path::new(&link).exists() || fs::symlink_metadata(&link).is_ok() {
        ctx.backup_file(&link);
        let _ = fs::remove_file(&link);
    }
    let _ = fs::create_dir_all(&dir);
    lchown(Path::new(&cfgdir), user);
    lchown(Path::new(&dir), user);
    let _ = crate::sys::files::symlink_force(Path::new(canonical), Path::new(&link));
    ctx.record_created_path(&link);
    lchown(Path::new(&link), user);
    ctx.log
        .debug(&format!("Linked {} -> {} ({})", link, canonical, user));
}

fn deploy_lsd_config(ctx: &mut Ctx) {
    let legacy_target = if ctx.settings.lsd_config_path.trim().is_empty() {
        LSD_CONFIG_CANONICAL.to_string()
    } else {
        ctx.settings.lsd_config_path.clone()
    };
    let canonical = LSD_CONFIG_CANONICAL;
    ctx.write_config_file(canonical, 0o644, LSD_CONFIG_CONTENT);
    if legacy_target != canonical && legacy_target != "/etc/xdg/lsd/config.yaml" {
        ctx.write_config_file(&legacy_target, 0o644, LSD_CONFIG_CONTENT);
    }
    lsd_ensure_user_symlink(ctx, "root", "/root");
    lsd_ensure_user_symlink(ctx, "root", "/etc/skel");

    let target = ctx.target_user().clone();
    if !target.is_root && target.exists {
        let home = ctx.target_home().to_string_lossy().into_owned();
        lsd_ensure_user_symlink(ctx, &target.name, &home);
    }

    if !ctx.dry_run && crate::sys::cmd::have("lsd") {
        let out = Command::new("lsd")
            .args(["--config-file", canonical, "--color=never", "-l", "/"])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                ctx.log
                    .ok(&format!("Verified lsd reads {} without errors", canonical));
            }
            Ok(o) => {
                let first = String::from_utf8_lossy(&o.stderr)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                ctx.log.warn(&format!(
                    "lsd reported an issue while reading {}: {}",
                    canonical, first
                ));
            }
            Err(_) => {}
        }
    }
}

fn deploy_global_aliases(ctx: &mut Ctx) {
    let path = ctx.settings.aliases_file.clone();
    ctx.write_config_file(&path, 0o644, ALIASES_CONTENT);
    let target = ctx.target_user().clone();
    if !target.is_root && target.exists {
        ctx.write_user_config_file(".config/temper/aliases.sh", 0o644, ALIASES_CONTENT);
    }
}

fn deploy_zsh_alias_hook(ctx: &mut Ctx) {
    let aliases = ctx.settings.aliases_file.clone();
    for rc_file in ["/etc/zsh/zshrc", "/etc/zshrc"] {
        let p = Path::new(rc_file);
        if !p.is_file() {
            continue;
        }
        let existing = fs::read_to_string(p).unwrap_or_default();
        if existing
            .lines()
            .any(|l| l.starts_with("# >>> temper aliases >>>"))
        {
            ctx.log
                .debug(&format!("zsh alias hook already present in {}", rc_file));
            continue;
        }
        if ctx.dry_run {
            ctx.log.info(&format!(
                "[dry-run] would add aliases source hook to {}",
                rc_file
            ));
            continue;
        }
        let mut out = existing;
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!(
            "\n# >>> temper aliases >>>\nif [ -r {} ]; then\n    . {}\nfi\n# <<< temper aliases <<<\n",
            sh_single_quote(&aliases),
            sh_single_quote(&aliases)
        ));
        ctx.write_config_file(rc_file, 0o644, &out);
        ctx.log
            .info(&format!("Added global aliases hook to {}", rc_file));
    }
}

pub fn run(ctx: &mut Ctx) -> Result<()> {
    let mut failed: Option<anyhow::Error> = None;
    if let Err(e) = install_essentials(ctx) {
        failed = Some(e);
    }
    if gh_requested(ctx) {
        if let Err(e) = install_gh_cli(ctx) {
            ctx.log
                .warn(&format!("GitHub CLI installation failed: {}", e));
            if failed.is_none() {
                failed = Some(e);
            }
        }
    }
    if lsd_requested(ctx) {
        match install_lsd(ctx) {
            Ok(()) => {
                if crate::sys::cmd::have("lsd") && lsd_config_requested(ctx) {
                    deploy_lsd_config(ctx);
                } else {
                    ctx.log.info(
                        "lsd custom config disabled (TEMPER_LSD_CUSTOM_CONFIG=0) or lsd not installed; skipping",
                    );
                }
            }
            Err(e) => {
                ctx.log
                    .warn("lsd installation failed; skipping lsd configuration");
                if failed.is_none() {
                    failed = Some(e);
                }
            }
        }
    }
    if is_truthy(&ctx.settings.install_aliases) {
        deploy_global_aliases(ctx);
        deploy_zsh_alias_hook(ctx);
    }
    if let Err(e) = configure_bash_completion(ctx) {
        ctx.log
            .warn(&format!("Bash completion setup failed: {} (continuing)", e));
    }
    match failed {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

pub fn summary(ctx: &Ctx) -> String {
    let s = &ctx.settings;
    let mut out = format!("Essentials: {}\n", s.packages);
    if !s.extra_packages.trim().is_empty() {
        out.push_str(&format!("Extra packages: {}\n", s.extra_packages));
    }
    let lsd_on = lsd_requested(ctx);
    out.push_str(&format!(
        "lsd: {} (custom config {}; global config {})\nGlobal aliases: {} ({})\nBash completion: {} ({}; {})",
        lsd_on,
        s.lsd_custom_config,
        LSD_CONFIG_CANONICAL,
        s.install_aliases,
        s.aliases_file,
        s.bash_completion,
        COMPLETION_PROFILE_PATH,
        TEMPER_COMPLETION_PATH
    ));
    out
}

fn strip_temper_alias_block(text: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "# >>> temper aliases >>>" {
            inside = true;
            continue;
        }
        if inside {
            if trimmed == "# <<< temper aliases <<<" {
                inside = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn remove_lsd_symlink(ctx: &mut Ctx, path: &str) {
    let p = Path::new(path);
    if let Ok(target) = fs::read_link(p) {
        if target == Path::new(LSD_CONFIG_CANONICAL) {
            ctx.purge_file(path);
        }
    }
}

pub fn uninstall(ctx: &mut Ctx, purge_packages: bool) -> Result<()> {
    crate::uninstall::apply_manifest_revert_with(ctx, "packages", &["/usr/local/bin/lsd"]);
    let aliases = {
        let a = ctx.settings.aliases_file.trim();
        if a.is_empty() {
            "/etc/profile.d/aliases.sh".to_string()
        } else {
            a.to_string()
        }
    };
    crate::uninstall::purge_unmanifested(ctx, "packages", &aliases);
    crate::uninstall::purge_unmanifested(ctx, "packages", "/etc/profile.d/aliases.sh");
    for rc in ["/etc/zsh/zshrc", "/etc/zshrc"] {
        if let Ok(existing) = fs::read_to_string(rc) {
            if existing.contains("# >>> temper aliases >>>") {
                let stripped = strip_temper_alias_block(&existing);
                if stripped != existing {
                    ctx.purge_write_file(rc, 0o644, &stripped);
                }
            }
        }
    }
    crate::uninstall::purge_unmanifested(ctx, "packages", COMPLETION_PROFILE_PATH);
    crate::uninstall::purge_unmanifested(ctx, "packages", TEMPER_COMPLETION_PATH);
    crate::uninstall::purge_unmanifested(ctx, "packages", LSD_CONFIG_CANONICAL);
    crate::uninstall::purge_unmanifested(ctx, "packages", "/etc/xdg/lsd/config.yaml");
    let custom = ctx.settings.lsd_config_path.trim().to_string();
    if !custom.is_empty() && custom != LSD_CONFIG_CANONICAL && custom != "/etc/xdg/lsd/config.yaml"
    {
        crate::uninstall::purge_unmanifested(ctx, "packages", &custom);
    }
    remove_lsd_symlink(ctx, "/root/.config/lsd/config.yaml");
    remove_lsd_symlink(ctx, "/etc/skel/.config/lsd/config.yaml");
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 7 {
                continue;
            }
            let (uid, home) = (fields[2], fields[5]);
            if uid.parse::<u32>().map(|u| u >= 1000).unwrap_or(false) && !home.is_empty() {
                remove_lsd_symlink(ctx, &format!("{}/.config/lsd/config.yaml", home));
            }
        }
    }
    if purge_packages {
        ctx.purge_file("/usr/local/bin/lsd");
        if let Some(entry) = ctx.manifest_entry("packages") {
            if !entry.packages.is_empty() {
                crate::sys::pkg::pm_remove(ctx, &entry.packages)?;
            }
        }
    }
    ctx.log.info("packages module reverted");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn essential_package_lists_exclude_lsd_and_gh() {
        let settings = Settings {
            packages: format!("curl,lsd,{},btop,jq,gh", crate::pkglist::LSD_WITH_CONFIG),
            extra_packages: "tmux lsd gh".into(),
            ..Default::default()
        };
        let (required, optional) = essential_package_lists(&settings);
        assert!(!required.iter().any(|p| p == "lsd"), "{:?}", required);
        assert!(!required.iter().any(|p| p == "gh"), "{:?}", required);
        assert!(
            !required
                .iter()
                .any(|p| p == crate::pkglist::LSD_WITH_CONFIG),
            "{:?}",
            required
        );
        assert!(required.contains(&"curl".to_string()));
        assert!(required.contains(&"jq".to_string()));
        assert!(required.contains(&"tmux".to_string()));
        assert_eq!(optional, vec!["btop".to_string()]);
        // lsd still installs through install_lsd when selected.
        let ctx = Ctx::new(settings, false, true, false);
        assert!(lsd_requested(&ctx));
        assert!(gh_requested(&ctx));
        let no_lsd = Settings {
            packages: "curl,jq".into(),
            extra_packages: String::new(),
            install_lsd: "0".into(),
            ..Default::default()
        };
        let no_lsd_ctx = Ctx::new(no_lsd, false, true, false);
        assert!(!lsd_requested(&no_lsd_ctx));
        assert!(!gh_requested(&no_lsd_ctx));
    }

    #[test]
    fn lsd_config_requires_requested_lsd_and_enabled_setting() {
        let selected_without_config = Settings {
            packages: "lsd".into(),
            extra_packages: String::new(),
            install_lsd: "0".into(),
            lsd_custom_config: "0".into(),
            ..Default::default()
        };
        let ctx = Ctx::new(selected_without_config, false, true, false);
        assert!(lsd_requested(&ctx));
        assert!(!lsd_config_requested(&ctx));

        let virtual_with_config = Settings {
            packages: format!("curl,{}", crate::pkglist::LSD_WITH_CONFIG),
            extra_packages: String::new(),
            install_lsd: "0".into(),
            lsd_custom_config: "1".into(),
            ..Default::default()
        };
        let ctx = Ctx::new(virtual_with_config, false, true, false);
        assert!(lsd_requested(&ctx));
        assert!(lsd_config_requested(&ctx));

        let no_lsd = Settings {
            packages: "curl".into(),
            extra_packages: String::new(),
            install_lsd: "0".into(),
            lsd_custom_config: "1".into(),
            ..Default::default()
        };
        let ctx = Ctx::new(no_lsd.clone(), false, true, false);
        assert!(!lsd_requested(&ctx));
        assert!(!lsd_config_requested(&ctx));

        let legacy = Settings {
            install_lsd: "1".into(),
            ..no_lsd
        };
        let ctx = Ctx::new(legacy, false, true, false);
        assert!(lsd_requested(&ctx));
        assert!(lsd_config_requested(&ctx));
    }

    #[test]
    fn lsd_config_deploy_is_canonical_and_symlinked_without_xdg_copy() {
        let mut ctx = Ctx::new(
            Settings {
                lsd_config_path: LSD_CONFIG_CANONICAL.into(),
                ..Default::default()
            },
            false,
            true,
            false,
        );
        deploy_lsd_config(&mut ctx);
        let log =
            std::fs::read_to_string(ctx.log_file_path().expect("dry-run log")).unwrap_or_default();
        assert!(log.contains(LSD_CONFIG_CANONICAL), "{log}");
        assert!(log.contains("mode 0644"), "{log}");
        assert!(log.contains("/root/.config/lsd/config.yaml"), "{log}");
        assert!(log.contains("/etc/skel/.config/lsd/config.yaml"), "{log}");
        assert!(!log.contains("/etc/xdg/lsd/config.yaml"), "{log}");
    }

    #[test]
    fn gh_cli_uses_official_repositories_and_is_dry_run_safe() {
        assert_eq!(
            GH_APT_KEY_URL,
            "https://cli.github.com/packages/githubcli-archive-keyring.gpg"
        );
        assert_eq!(
            GH_RPM_REPO_URL,
            "https://cli.github.com/packages/rpm/gh-cli.repo"
        );
        let amd64 = gh_apt_source_line("amd64");
        assert!(
            amd64.starts_with(
                "deb [arch=amd64,signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg]"
            ),
            "{amd64}"
        );
        assert!(amd64.contains("https://cli.github.com/packages stable main"));
        let other = gh_apt_source_line("riscv64");
        assert!(
            other.starts_with("deb [signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg]"),
            "{other}"
        );
        // Requesting gh through packages or extra_packages triggers the helper.
        let from_list = Settings {
            packages: "curl,gh".into(),
            ..Default::default()
        };
        assert!(gh_requested(&Ctx::new(from_list, false, true, false)));
        let from_extra = Settings {
            packages: "curl".into(),
            extra_packages: "jq gh".into(),
            ..Default::default()
        };
        assert!(gh_requested(&Ctx::new(from_extra, false, true, false)));
        // Dry-run logs the planned official-repo install and performs no I/O.
        let mut ctx = Ctx::new(
            Settings {
                packages: "curl,gh".into(),
                ..Default::default()
            },
            false,
            true,
            false,
        );
        install_gh_cli(&mut ctx).expect("dry-run gh install");
        let log =
            std::fs::read_to_string(ctx.log_file_path().expect("dry-run log")).unwrap_or_default();
        assert!(log.contains("GitHub CLI"), "{log}");
        assert!(log.contains("gh"), "{log}");
    }

    #[test]
    fn server_tool_package_names_are_valid_across_families() {
        use crate::sys::pkg::map_package_name;
        for name in [
            "lsd",
            "wireguard-tools",
            "certbot",
            "fail2ban",
            "tuned",
            "smartmontools",
            "nano",
            "bash-completion",
            "ca-certificates",
        ] {
            assert_eq!(map_package_name("debian", name), name, "{name}");
            assert_eq!(map_package_name("rhel", name), name, "{name}");
        }
        assert_eq!(map_package_name("debian", "gnupg"), "gnupg");
        assert_eq!(map_package_name("rhel", "gnupg"), "gnupg2");
        assert_eq!(map_package_name("rhel", "dnsutils"), "bind-utils");
        assert_eq!(map_package_name("rhel", "iproute2"), "iproute");
    }

    #[test]
    fn aliases_are_root_and_no_sudo_safe() {
        assert!(ALIASES_CONTENT
            .contains("if [ \"$(id -u)\" -ne 0 ] && command -v sudo >/dev/null 2>&1; then"));
        assert!(ALIASES_CONTENT.contains("_temper_sudo=\"\""));
        assert!(ALIASES_CONTENT.contains("_temper_sudo=\"sudo \""));
        assert!(ALIASES_CONTENT.contains("alias l='ls -l'"));
        assert!(ALIASES_CONTENT.contains("alias ports=\"${_temper_sudo}"));
        assert!(ALIASES_CONTENT.contains("unset _temper_sudo"));
        assert!(ALIASES_CONTENT.contains("[ -r /etc/lsd/config.yaml ]"));
        assert!(LSD_CONFIG_CONTENT.contains("icons:"));
        for removed_key in ["literal:", "truncate-owner:"] {
            assert!(
                !LSD_CONFIG_CONTENT
                    .lines()
                    .any(|line| line.trim_start().starts_with(removed_key)),
                "shared lsd config still contains {removed_key}"
            );
        }
    }

    #[test]
    fn completion_profile_sources_bash_completion_for_interactive_shells() {
        assert!(COMPLETION_PROFILE_SCRIPT.contains("[ -n \"${BASH_VERSION:-}\" ]"));
        assert!(!COMPLETION_PROFILE_SCRIPT.contains("[["));
        assert!(COMPLETION_PROFILE_SCRIPT.contains("case \"$-\" in"));
        assert!(COMPLETION_PROFILE_SCRIPT.contains("*i*)"));
        assert!(COMPLETION_PROFILE_SCRIPT.contains("type _init_completion"));
        assert!(COMPLETION_PROFILE_SCRIPT.contains("/usr/share/bash-completion/bash_completion"));
        assert!(COMPLETION_PROFILE_SCRIPT.contains("/etc/bash_completion"));
        assert!(COMPLETION_PROFILE_SCRIPT.contains(". /usr/share/bash-completion/bash_completion"));
        assert_eq!(
            COMPLETION_PROFILE_PATH,
            "/etc/profile.d/99-temper-completion.sh"
        );
    }

    #[test]
    fn temper_completion_script_covers_cli_flags() {
        for flag in [
            "--help",
            "--version",
            "-y",
            "-v",
            "--dry-run",
            "--unattended",
            "--yes",
            "--non-interactive",
            "--config",
            "--config-b64",
            "--no-state",
            "--reset-state",
            "--health",
            "--audit",
            "--uninstall",
            "--purge-packages",
            "--update",
            "--install",
            "--verbose",
            "--export-json",
            "--export-env",
            "--export-b64",
            "--proxy-on",
            "--proxy-off",
            "--confirm-ssh",
            "--check-update",
            "--cleanup",
        ] {
            assert!(
                TEMPER_COMPLETION_SCRIPT.contains(flag),
                "missing completion flag {}",
                flag
            );
        }
        for removed in ["--modules", "--save-state"] {
            assert!(
                !TEMPER_COMPLETION_SCRIPT.contains(removed),
                "completion still mentions unknown flag {}",
                removed
            );
        }
        assert!(TEMPER_COMPLETION_SCRIPT.contains("complete -F _temper_complete temper"));
        assert!(TEMPER_COMPLETION_SCRIPT.contains("compgen -W"));
        assert_eq!(
            TEMPER_COMPLETION_PATH,
            "/usr/share/bash-completion/completions/temper"
        );
    }

    #[test]
    fn bash_completion_deploy_is_dry_run_safe_and_setting_gated() {
        let mut ctx = Ctx::new(
            Settings {
                bash_completion: "0".into(),
                ..Default::default()
            },
            false,
            true,
            false,
        );
        configure_bash_completion(&mut ctx).expect("disabled completion is a no-op");
        let log =
            std::fs::read_to_string(ctx.log_file_path().expect("dry-run context has a log file"))
                .unwrap_or_default();
        assert!(!log.contains(COMPLETION_PROFILE_PATH), "{log}");

        let mut ctx = Ctx::new(
            Settings {
                bash_completion: "1".into(),
                ..Default::default()
            },
            false,
            true,
            false,
        );
        configure_bash_completion(&mut ctx).expect("dry-run completion setup");
        let log =
            std::fs::read_to_string(ctx.log_file_path().expect("dry-run context has a log file"))
                .unwrap_or_default();
        assert!(log.contains(COMPLETION_PROFILE_PATH), "{log}");
        assert!(log.contains(TEMPER_COMPLETION_PATH), "{log}");
        assert!(log.contains("mode 0644"), "{log}");
    }
}
