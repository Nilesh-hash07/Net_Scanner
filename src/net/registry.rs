pub use crate::state::DeviceAlias;
use anyhow::{anyhow, Context, Result};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;

/// Normalizes a MAC address string (`aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff`)
/// into canonical uppercase `XX:XX:XX:XX:XX:XX`. Returns `None` for invalid, zero, or broadcast MACs.
pub fn normalize_mac(raw: &str) -> Option<String> {
    let hex_only: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex_only.len() != 12 {
        return None;
    }
    let bytes = hex_only.as_bytes();
    let formatted = format!(
        "{}{}:{}{}:{}{}:{}{}:{}{}:{}{}",
        bytes[0] as char,
        bytes[1] as char,
        bytes[2] as char,
        bytes[3] as char,
        bytes[4] as char,
        bytes[5] as char,
        bytes[6] as char,
        bytes[7] as char,
        bytes[8] as char,
        bytes[9] as char,
        bytes[10] as char,
        bytes[11] as char
    );
    if formatted == "00:00:00:00:00:00" || formatted == "FF:FF:FF:FF:FF:FF" {
        return None;
    }
    Some(formatted)
}

#[derive(Debug, Clone)]
pub struct DeviceRegistry {
    path: PathBuf,
    entries: BTreeMap<String, DeviceAlias>,
}

impl DeviceRegistry {
    /// Loads `devices.json` from `path` (non-fatal if missing). Normalizes all MAC keys.
    pub fn load(path: PathBuf) -> (Self, Option<String>) {
        let mut entries = BTreeMap::new();
        if !path.exists() {
            return (
                Self { path, entries },
                Some("No existing devices.json found; starting with empty registry".to_string()),
            );
        }

        let content = match fs::read_to_string(&path) {
            Ok(c) => c,
            Err(err) => {
                return (
                    Self { path, entries },
                    Some(format!("Failed reading devices registry: {}", err)),
                );
            }
        };

        if content.trim().is_empty() {
            return (Self { path, entries }, None);
        }

        match serde_json::from_str::<HashMap<String, DeviceAlias>>(&content) {
            Ok(raw_map) => {
                for (raw_mac, mut alias) in raw_map {
                    if let Some(norm) = normalize_mac(&raw_mac) {
                        alias.name = alias.name.trim().to_string();
                        alias.role = alias.role.trim().to_string();
                        if !alias.name.is_empty() {
                            entries.insert(norm, alias);
                        }
                    }
                }
                (Self { path, entries }, None)
            }
            Err(err) => (
                Self { path, entries },
                Some(format!("Failed parsing devices.json: {}", err)),
            ),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn to_hashmap(&self) -> HashMap<String, DeviceAlias> {
        self.entries
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Updates the in-memory registry and atomically persists it via `.tmp` + `rename`.
    pub fn upsert_and_save(
        &mut self,
        raw_mac: &str,
        mut alias: DeviceAlias,
    ) -> Result<(String, DeviceAlias)> {
        let norm_mac = normalize_mac(raw_mac)
            .ok_or_else(|| anyhow!("Invalid MAC address '{}'", raw_mac))?;
        alias.name = alias.name.trim().to_string();
        alias.role = alias.role.trim().to_string();
        if alias.name.is_empty() {
            return Err(anyhow!("Device name cannot be empty"));
        }

        self.entries.insert(norm_mac.clone(), alias.clone());
        self.save_atomic()?;
        Ok((norm_mac, alias))
    }

    /// Writes the JSON registry to `<path>.tmp`, flushes via `sync_all`, and atomically renames into place.
    pub fn save_atomic(&self) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("Failed to create directory {:?}", parent))?;
            }
        }

        let mut tmp_os = self.path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = PathBuf::from(tmp_os);

        let serialized = serde_json::to_string_pretty(&self.entries)
            .context("Failed to serialize device registry JSON")?;

        {
            let mut file = File::create(&tmp_path)
                .with_context(|| format!("Failed to create temp file {:?}", tmp_path))?;
            file.write_all(serialized.as_bytes())
                .with_context(|| format!("Failed writing temp file {:?}", tmp_path))?;
            file.write_all(b"\n")
                .with_context(|| format!("Failed writing trailing newline {:?}", tmp_path))?;
            file.sync_all()
                .with_context(|| format!("Failed syncing temp file {:?}", tmp_path))?;
        }

        fs::rename(&tmp_path, &self.path).with_context(|| {
            format!(
                "Failed atomic rename {:?} -> {:?}",
                tmp_path, self.path
            )
        })?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_various_mac_formats() {
        assert_eq!(
            normalize_mac("aa-bb-cc-dd-ee-ff").as_deref(),
            Some("AA:BB:CC:DD:EE:FF")
        );
        assert_eq!(
            normalize_mac("aabb.ccdd.eeff").as_deref(),
            Some("AA:BB:CC:DD:EE:FF")
        );
        assert_eq!(normalize_mac("00:00:00:00:00:00"), None);
        assert_eq!(normalize_mac("not-a-mac"), None);
    }

    #[test]
    fn atomic_save_and_reload_roundtrip() {
        let mut p = std::env::temp_dir();
        p.push(format!("netscan_registry_test_{}.json", std::process::id()));
        let _ = fs::remove_file(&p);

        let (mut reg, _) = DeviceRegistry::load(p.clone());
        let saved = reg.upsert_and_save(
            "aa:11:bb:22:cc:33",
            DeviceAlias {
                name: "Core NAS".to_string(),
                role: "Storage".to_string(),
                pinned: true,
            },
        );
        assert!(saved.is_ok());

        let (reloaded, warn) = DeviceRegistry::load(p.clone());
        assert!(warn.is_none());
        assert_eq!(reloaded.len(), 1);
        let map = reloaded.to_hashmap();
        assert_eq!(
            map.get("AA:11:BB:22:CC:33").map(|d| d.name.as_str()),
            Some("Core NAS")
        );
        let _ = fs::remove_file(&p);
    }
}
