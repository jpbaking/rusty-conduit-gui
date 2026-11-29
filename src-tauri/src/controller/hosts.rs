//! Host profiles and app-owned host-key pins, shared by every Tunnel.

use std::collections::HashSet;
use std::path::Path;

use conduit_core::{
    parse_openssh_known_hosts_for_host, AppConfig, AuthMethod, HostKeyEntry, HostKeyLookup,
    HostKeyRecord, HostProfile, Timestamp, Tunnel,
};
use conduit_runtime::HostKeyPrompt;
use serde::Serialize;
use uuid::Uuid;

use super::{AppController, AppError};

/// Per-hop result of a chain test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HopTestResult {
    pub hop_index: usize,
    pub hop_id: String,
    pub host: String,
    pub port: u16,
    /// `connected` | `failed` | `host_key_unknown` | `not_attempted`.
    pub status: &'static str,
    pub error: Option<String>,
    pub elapsed_ms: u64,
    /// The key the hop presented, when it is not pinned yet. The user may trust it, then retest.
    pub host_key: Option<HostKeyPrompt>,
}

fn not_found(kind: &'static str, id: impl ToString) -> AppError {
    AppError::NotFound { kind, id: id.to_string() }
}

/// Rejects auth methods that point at records the vault does not hold.
fn check_auth_refs(
    config: &AppConfig,
    records: &HashSet<String>,
    auth: &[AuthMethod],
) -> Result<(), AppError> {
    for method in auth {
        match method {
            AuthMethod::Key { key } if !config.keys.iter().any(|k| k.id == *key) => {
                return Err(not_found("key", key));
            }
            AuthMethod::Password { secret } if !records.contains(&secret.to_string()) => {
                return Err(not_found("secret", secret));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Applies `edit` to every hop linked to host `id` and returns the Tunnels it changed.
fn edit_linked_hops(
    config: &mut AppConfig,
    id: Uuid,
    mut edit: impl FnMut(&mut HostProfile),
) -> Vec<Tunnel> {
    let mut changed = Vec::new();
    for tunnel in &mut config.tunnels {
        let mut touched = false;
        for hop in tunnel.hops.iter_mut().filter(|h| h.host.id == id) {
            edit(&mut hop.host);
            touched = true;
        }
        if touched {
            changed.push(tunnel.clone());
        }
    }
    changed
}

impl AppController {
    pub fn list_hosts(&self) -> Vec<HostProfile> {
        self.config_snapshot().hosts
    }

    /// Saves a host. Tunnel hops linked to it (by `host.id`) receive the new connection details.
    pub fn upsert_host(&self, mut host: HostProfile) -> Result<HostProfile, AppError> {
        if host.id.is_nil() {
            host.id = Uuid::new_v4();
        }
        for (label, value) in [("name", &host.name), ("host", &host.host), ("user", &host.user)] {
            if value.trim().is_empty() {
                return Err(AppError::Invalid(format!("host {label} must not be empty")));
            }
        }
        let records = self.record_ids_v2();
        let saved = host.clone();
        let changed = self.mutate_config(|config| {
            check_auth_refs(config, &records, &host.auth)?;
            let changed = edit_linked_hops(config, host.id, |linked| *linked = host.clone());
            match config.hosts.iter_mut().find(|h| h.id == host.id) {
                Some(existing) => *existing = host,
                None => config.hosts.push(host),
            }
            Ok(changed)
        })?;
        self.sync_tunnels(changed);
        Ok(saved)
    }

    /// Deletes a host. Linked Tunnel hops keep working from their inline copy and become
    /// unlinked.
    pub fn delete_host(&self, id: Uuid) -> Result<(), AppError> {
        let changed = self.mutate_config(|config| {
            let before = config.hosts.len();
            config.hosts.retain(|h| h.id != id);
            if config.hosts.len() == before {
                return Err(not_found("host", id));
            }
            Ok(edit_linked_hops(config, id, |linked| linked.id = Uuid::nil()))
        })?;
        self.sync_tunnels(changed);
        Ok(())
    }

    /// Returns all app-owned host-key pins (read-only metadata, never reads `~/.ssh/known_hosts`).
    pub fn list_host_key_pins(&self) -> Vec<conduit_core::HostKeyEntry> {
        self.known_hosts()
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .clone()
    }

    /// Forgets a pin so the next connection asks again. Returns whether a pin existed.
    pub fn reset_host_key(&self, hop_id: &str, host: &str, port: u16) -> Result<bool, AppError> {
        let removed = {
            let mut store = self
                .known_hosts()
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = store.entries.len();
            store
                .entries
                .retain(|e| !(e.key.hop_id == hop_id && e.key.host == host && e.key.port == port));
            store.entries.len() != before
        };
        if removed {
            self.persist_known_hosts()?;
        }
        Ok(removed)
    }

    /// Pins the key for `(hop_id, host, port)` from an OpenSSH `known_hosts` file the user chose.
    ///
    /// Reads only `path`, which the user supplies explicitly; `~/.ssh/known_hosts` is never read
    /// or used as a default. The first matching key replaces any existing pin and is saved.
    pub fn import_known_host_from_file(
        &self,
        hop_id: &str,
        host: &str,
        port: u16,
        path: &Path,
    ) -> Result<HostKeyEntry, AppError> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| AppError::Io(format!("cannot read {}: {e}", path.display())))?;
        let imported = parse_openssh_known_hosts_for_host(&content, host, port)
            .into_iter()
            .next()
            .ok_or_else(|| not_found("known_hosts entry", format!("{host}:{port} in {}", path.display())))?;
        let entry = HostKeyEntry {
            key: HostKeyLookup { hop_id: hop_id.to_string(), host: host.to_string(), port },
            record: HostKeyRecord {
                algorithm: imported.algorithm,
                fingerprint_sha256: imported.fingerprint_sha256,
                first_seen: Timestamp::now(),
                approved: true,
                public_key_openssh: Some(imported.public_key),
            },
        };
        self.known_hosts()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(entry.key.clone(), entry.record.clone());
        self.persist_known_hosts()?;
        Ok(entry)
    }

    /// Pins the unknown key the latest chain test of `id` saw, and saves it.
    ///
    /// `sha256` must be the fingerprint the user saw. A pin that already holds a different key
    /// is never replaced here: the user resets it explicitly first.
    pub fn trust_tested_host_key(&self, id: Uuid, sha256: &str) -> Result<HostKeyEntry, AppError> {
        let prompt = {
            let mut tested = self.tested_host_keys();
            match tested.get(&id) {
                None => return Err(not_found("tested host key", id)),
                Some(prompt) if prompt.sha256 != sha256 => {
                    return Err(AppError::Invalid(
                        "the host key changed since it was shown; test the chain again".into(),
                    ));
                }
                Some(_) => tested.remove(&id).expect("checked above"),
            }
        };
        let key = HostKeyLookup { hop_id: prompt.hop_id, host: prompt.host, port: prompt.port };
        let record = {
            let mut store = self
                .known_hosts()
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let existing = store.get(&key.hop_id, &key.host, key.port);
            if existing.is_some_and(|pin| pin.fingerprint_sha256 != prompt.sha256) {
                return Err(AppError::Invalid(
                    "this hop already has a different pinned key; reset it first".into(),
                ));
            }
            let record = HostKeyRecord {
                algorithm: prompt.algorithm,
                fingerprint_sha256: prompt.sha256,
                first_seen: existing.map_or_else(Timestamp::now, |pin| pin.first_seen),
                approved: true,
                public_key_openssh: prompt.public_key_openssh,
            };
            store.insert(key.clone(), record.clone());
            record
        };
        self.persist_known_hosts()?;
        Ok(HostKeyEntry { key, record })
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::super::tunnels::tests::tunnel;
    use super::*;
    use conduit_core::{load_known_hosts, KeyId};

    // Generated with `ssh-keygen -t ed25519`; fingerprint from `ssh-keygen -l`; hashed with
    // `ssh-keygen -H` for `example.com` (port 22).
    const IMPORT_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIMAKvbC1OkNvrNiAjJ6wli5nNQS5707OnbcrowxpV2Q";
    const IMPORT_FP: &str = "SHA256:9I6JDw93SZWDRe51mShFze57vAaKMdUWr3LkP0+FEEM";
    const IMPORT_HASHED_22: &str = "|1|P/k1CxSv4YGoqUDOlqdNkrBY8L4=|RBraJUa1OYhkRqoJgqCS5mwsc94=";

    fn write_known_hosts(dir: &TempDir, content: &str) -> std::path::PathBuf {
        let path = dir.path().join("user-known_hosts");
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn import_known_host_plain_entry_pins_and_persists() {
        let dir = TempDir::new();
        let c = controller(&dir);
        let path = write_known_hosts(&dir, &format!("# comment\n[example.com]:2222 {IMPORT_KEY}\n"));

        let entry = c.import_known_host_from_file("hop-1", "example.com", 2222, &path).unwrap();
        assert_eq!(entry.key, HostKeyLookup { hop_id: "hop-1".into(), host: "example.com".into(), port: 2222 });
        assert_eq!(entry.record.algorithm, "ssh-ed25519");
        assert_eq!(entry.record.fingerprint_sha256, IMPORT_FP);
        assert_eq!(entry.record.public_key_openssh.as_deref(), Some(IMPORT_KEY));
        assert!(entry.record.approved);
        assert!(entry.record.first_seen.0 > 0);

        let saved = load_known_hosts(&dir.path().join("known_hosts.json")).unwrap();
        assert_eq!(saved.get("hop-1", "example.com", 2222), Some(&entry.record));
        assert_eq!(c.list_host_key_pins(), vec![entry]);
    }

    #[test]
    fn import_known_host_hashed_entry_replaces_existing_pin() {
        let dir = TempDir::new();
        let c = controller(&dir);
        c.known_hosts().write().unwrap().insert(
            HostKeyLookup { hop_id: "hop-1".into(), host: "example.com".into(), port: 22 },
            HostKeyRecord {
                algorithm: "ssh-rsa".into(),
                fingerprint_sha256: "SHA256:old".into(),
                first_seen: Timestamp(1),
                approved: true,
                public_key_openssh: None,
            },
        );
        let path = write_known_hosts(&dir, &format!("{IMPORT_HASHED_22} {IMPORT_KEY}\n"));

        let entry = c.import_known_host_from_file("hop-1", "example.com", 22, &path).unwrap();
        assert_eq!(entry.record.fingerprint_sha256, IMPORT_FP);
        let saved = load_known_hosts(&dir.path().join("known_hosts.json")).unwrap();
        assert_eq!(saved.entries.len(), 1);
        assert_eq!(saved.get("hop-1", "example.com", 22).unwrap().fingerprint_sha256, IMPORT_FP);
    }

    #[test]
    fn import_known_host_without_match_is_not_found_and_pins_nothing() {
        let dir = TempDir::new();
        let c = controller(&dir);
        let path = write_known_hosts(&dir, &format!("other.com {IMPORT_KEY}\n@revoked example.com {IMPORT_KEY}\n"));

        let err = c.import_known_host_from_file("hop-1", "example.com", 22, &path).unwrap_err();
        assert!(matches!(err, AppError::NotFound { .. }), "{err:?}");
        assert!(c.known_hosts().read().unwrap().entries.is_empty());
        assert!(!dir.path().join("known_hosts.json").exists());
    }

    #[test]
    fn import_known_host_missing_file_is_an_io_error() {
        let dir = TempDir::new();
        let c = controller(&dir);
        let err = c
            .import_known_host_from_file("hop-1", "example.com", 22, &dir.path().join("missing"))
            .unwrap_err();
        assert!(matches!(err, AppError::Io(_)), "{err:?}");
        assert!(c.known_hosts().read().unwrap().entries.is_empty());
    }

    #[tokio::test]
    async fn hosts_crud_propagates_to_linked_tunnel_hops() {
        let dir = TempDir::new();
        let c = controller(&dir);
        let saved = c.upsert_host(host("bastion", 22, Vec::new())).unwrap();
        assert!(!saved.id.is_nil());

        let mut linked = tunnel("linked", 22);
        linked.hops[0].host = saved.clone();
        let linked = c.upsert_tunnel(linked).unwrap();
        let unlinked = c.upsert_tunnel(tunnel("unlinked", 22)).unwrap();

        let mut moved = saved.clone();
        moved.port = 2222;
        c.upsert_host(moved).unwrap();
        assert_eq!(c.list_hosts()[0].port, 2222);
        assert_eq!(c.tunnel_profile(linked.id).unwrap().hops[0].host.port, 2222);
        assert_eq!(c.tunnel_profile(unlinked.id).unwrap(), unlinked);
        assert_eq!(c.tunnels().tunnels().iter().find(|t| t.id == linked.id).unwrap().hops[0].host.port, 2222);

        c.delete_host(saved.id).unwrap();
        assert!(c.list_hosts().is_empty());
        let hop = c.tunnel_profile(linked.id).unwrap().hops[0].clone();
        assert_eq!(hop.host.port, 2222, "the inline copy keeps working");
        assert!(hop.host.id.is_nil());
        assert!(matches!(c.delete_host(saved.id), Err(AppError::NotFound { .. })));
    }

    #[tokio::test]
    async fn hosts_validation() {
        let dir = TempDir::new();
        let c = controller(&dir);
        let mut blank = host("h", 22, Vec::new());
        blank.user = " ".into();
        assert!(matches!(c.upsert_host(blank), Err(AppError::Invalid(_))));
        let dangling = host("h", 22, vec![AuthMethod::Key { key: KeyId::new() }]);
        assert!(matches!(c.upsert_host(dangling), Err(AppError::NotFound { .. })));
    }

}
