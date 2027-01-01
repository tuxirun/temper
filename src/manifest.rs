// SPDX-License-Identifier: AGPL-3.0-or-later

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_MANIFEST_PATH: &str = "/etc/temper/manifest.toml";

pub fn manifest_path() -> PathBuf {
    PathBuf::from(
        std::env::var("TEMPER_MANIFEST_FILE").unwrap_or_else(|_| DEFAULT_MANIFEST_PATH.into()),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModifiedFile {
    pub path: String,
    pub backup: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModuleManifest {
    #[serde(default)]
    pub applied_at: String,
    #[serde(default)]
    pub created: Vec<String>,
    #[serde(default)]
    pub modified: Vec<ModifiedFile>,
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub meta: BTreeMap<String, String>,
    #[serde(default)]
    pub last_status: String,
    #[serde(default)]
    pub last_error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    #[serde(default)]
    pub schema: u32,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub preset_name: String,
    #[serde(default)]
    pub modules: BTreeMap<String, ModuleManifest>,
}

impl Manifest {
    pub fn load_from(path: &Path) -> Self {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => return Self::default(),
        };
        let mut manifest: Manifest = toml::from_str(&text).unwrap_or_default();
        if manifest.schema == 0 {
            manifest.schema = 1;
        }
        manifest
    }

    pub fn load() -> Self {
        Self::load_from(&manifest_path())
    }

    pub fn save_to(&mut self, path: &Path) -> Result<()> {
        self.schema = 1;
        self.updated_at = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let text = toml::to_string_pretty(self).context("failed to serialize manifest")?;
        crate::sys::files::write_atomic(path, 0o600, text.as_bytes())
            .with_context(|| format!("failed to write manifest {}", path.display()))?;
        let _ = crate::sys::files::selinux_relabel(path);
        Ok(())
    }

    /// Merge another manifest into this one. Existing backup paths are kept
    /// when they are older/equal so the earliest backup is preserved.
    pub fn merge(&mut self, other: &Manifest) {
        if !other.preset_name.is_empty() {
            self.preset_name = other.preset_name.clone();
        }
        for (name, incoming) in &other.modules {
            let entry = self.modules.entry(name.clone()).or_default();
            if !incoming.applied_at.is_empty()
                && (entry.applied_at.is_empty() || incoming.applied_at > entry.applied_at)
            {
                entry.applied_at = incoming.applied_at.clone();
            }
            for path in &incoming.created {
                if !entry.created.contains(path) {
                    entry.created.push(path.clone());
                }
            }
            for changed in &incoming.modified {
                if let Some(existing) = entry.modified.iter_mut().find(|m| m.path == changed.path) {
                    if existing.backup.is_empty()
                        || (!changed.backup.is_empty() && changed.backup < existing.backup)
                    {
                        existing.backup = changed.backup.clone();
                    }
                } else {
                    entry.modified.push(changed.clone());
                }
            }
            for pkg in &incoming.packages {
                if !entry.packages.contains(pkg) {
                    entry.packages.push(pkg.clone());
                }
            }
            for (k, v) in &incoming.meta {
                entry.meta.entry(k.clone()).or_insert_with(|| v.clone());
            }
            if !incoming.last_status.is_empty() {
                entry.last_status = incoming.last_status.clone();
                entry.last_error = incoming.last_error.clone();
            }
        }
    }

    fn module_mut(&mut self, name: &str) -> &mut ModuleManifest {
        self.modules.entry(name.to_string()).or_default()
    }

    pub fn mark_applied(&mut self, name: &str) {
        let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        self.module_mut(name).applied_at = now;
    }

    pub fn record_created(&mut self, name: &str, path: &str) {
        let entry = self.module_mut(name);
        if !entry.created.iter().any(|p| p == path) {
            entry.created.push(path.to_string());
        }
    }

    pub fn record_modified(&mut self, name: &str, path: &str, backup: &str) {
        let entry = self.module_mut(name);
        if let Some(existing) = entry.modified.iter_mut().find(|m| m.path == path) {
            if existing.backup.is_empty()
                || (!backup.is_empty() && backup < existing.backup.as_str())
            {
                existing.backup = backup.to_string();
            }
        } else {
            entry.modified.push(ModifiedFile {
                path: path.to_string(),
                backup: backup.to_string(),
            });
        }
    }

    pub fn record_package(&mut self, name: &str, package: &str) {
        let entry = self.module_mut(name);
        if !entry.packages.iter().any(|p| p == package) {
            entry.packages.push(package.to_string());
        }
    }

    pub fn set_meta(&mut self, name: &str, key: &str, value: &str) {
        self.module_mut(name)
            .meta
            .insert(key.to_string(), value.to_string());
    }

    /// Record the outcome of the latest module run so the TUI can show
    /// `applied` / `failed` states and auto-queue failed modules for retry.
    pub fn record_run_result(&mut self, module: &str, ok: bool, error: Option<&str>) {
        let entry = self.module_mut(module);
        if ok {
            entry.last_status = "ok".to_string();
            entry.last_error.clear();
        } else {
            entry.last_status = "failed".to_string();
            entry.last_error = error
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
        }
    }

    pub fn remove_module(&mut self, name: &str) -> Option<ModuleManifest> {
        self.modules.remove(name)
    }

    pub fn entry(&self, name: &str) -> Option<&ModuleManifest> {
        self.modules.get(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_save_load_roundtrip_and_merge_preserves_earliest_backup() {
        let dir = std::env::temp_dir().join(format!("temper-manifest-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("manifest.toml");

        let mut m = Manifest::default();
        m.mark_applied("ssh");
        m.record_created("ssh", "/etc/ssh/sshd_config.d/99-temper-hardening.conf");
        m.record_modified(
            "ssh",
            "/etc/ssh/sshd_config",
            "/var/backups/temper-20260101-010101/etc/ssh/sshd_config",
        );
        m.record_package("packages", "jq");
        m.set_meta("security", "firewall_enabled", "1");
        m.save_to(&path).unwrap();
        let mut loaded = Manifest::load_from(&path);
        assert_eq!(loaded.entry("ssh").unwrap().created.len(), 1);
        assert_eq!(loaded.entry("ssh").unwrap().packages.len(), 0);
        assert_eq!(
            loaded.entry("ssh").unwrap().modified[0].backup,
            "/var/backups/temper-20260101-010101/etc/ssh/sshd_config"
        );
        assert_eq!(loaded.entry("packages").unwrap().packages[0], "jq");

        let mut newer = Manifest::default();
        newer.record_modified(
            "ssh",
            "/etc/ssh/sshd_config",
            "/var/backups/temper-20260202-020202/etc/ssh/sshd_config",
        );
        loaded.merge(&newer);
        assert_eq!(
            loaded.entry("ssh").unwrap().modified[0].backup,
            "/var/backups/temper-20260101-010101/etc/ssh/sshd_config"
        );
        loaded.remove_module("packages");
        assert!(loaded.entry("packages").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_persists_and_merges_preset_name() {
        let dir =
            std::env::temp_dir().join(format!("temper-manifest-preset-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("manifest.toml");

        let mut m = Manifest {
            preset_name: "Docker Host".into(),
            ..Default::default()
        };
        m.save_to(&path).unwrap();
        let loaded = Manifest::load_from(&path);
        assert_eq!(loaded.preset_name, "Docker Host");

        let mut kept = loaded.clone();
        let empty = Manifest::default();
        kept.merge(&empty);
        assert_eq!(kept.preset_name, "Docker Host");

        let incoming = Manifest {
            preset_name: "Fresh VPS Recommended".into(),
            ..Default::default()
        };
        kept.merge(&incoming);
        assert_eq!(kept.preset_name, "Fresh VPS Recommended");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_run_result_roundtrips_ok_and_failed_and_remove_clears() {
        let dir =
            std::env::temp_dir().join(format!("temper-manifest-run-result-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("manifest.toml");

        let mut m = Manifest::default();
        m.record_run_result("ssh", true, Some("ignored"));
        m.record_run_result("security", false, Some("boom\nsecond line"));
        assert_eq!(m.entry("ssh").unwrap().last_status, "ok");
        assert!(m.entry("ssh").unwrap().last_error.is_empty());
        assert_eq!(m.entry("security").unwrap().last_status, "failed");
        assert_eq!(m.entry("security").unwrap().last_error, "boom");
        m.save_to(&path).unwrap();

        let mut loaded = Manifest::load_from(&path);
        assert_eq!(loaded.entry("ssh").unwrap().last_status, "ok");
        assert_eq!(loaded.entry("security").unwrap().last_status, "failed");
        assert_eq!(loaded.entry("security").unwrap().last_error, "boom");
        // A later successful run clears the failure.
        loaded.record_run_result("security", true, None);
        assert_eq!(loaded.entry("security").unwrap().last_status, "ok");
        assert!(loaded.entry("security").unwrap().last_error.is_empty());
        // remove_module clears the recorded outcome with the entry.
        loaded.remove_module("security");
        assert!(loaded.entry("security").is_none());

        // A module that fails before touching any files or packages still
        // persists its failed outcome.
        let mut fresh = Manifest::default();
        fresh.record_run_result("containers", false, Some("no runtime installed"));
        fresh.save_to(&path).unwrap();
        let reloaded = Manifest::load_from(&path);
        assert_eq!(reloaded.entry("containers").unwrap().last_status, "failed");
        assert_eq!(
            reloaded.entry("containers").unwrap().last_error,
            "no runtime installed"
        );
        assert!(reloaded.entry("containers").unwrap().created.is_empty());
        assert!(reloaded.entry("containers").unwrap().modified.is_empty());
        assert!(reloaded.entry("containers").unwrap().packages.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
