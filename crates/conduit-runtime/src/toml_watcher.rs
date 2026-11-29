//! External TOML link mode: follow a `rusty-conduit-switch` `config.toml` on disk.
//!
//! [`spawn_toml_watcher`] follows the linked file with OS file events (`notify`: FSEvents,
//! inotify, ReadDirectoryChangesW) on its parent directory, so editors that replace the file and
//! Kubernetes ConfigMaps that swap the `..data` symlink are seen too. After an event it waits for
//! a quiet debounce window (clamped to [`MIN_DEBOUNCE_MS`]..=[`MAX_DEBOUNCE_MS`], but never longer
//! than [`MAX_WAIT_WINDOWS`] windows after the first event, so a steady stream of writes still
//! reports), then reads the file and reports it when its bytes changed. Where OS events are not
//! available it falls back to `notify`'s polling watcher at the debounce window.
//!
//! [`merge_external_toml`] folds a parsed file into the running [`Proxy`], keeping the app-owned
//! fields (`id`, `name`, `source`, `autostart`, `enabled`, `mitm`) and the vaulted password of
//! every profile whose name still matches. Inline passwords in the file are never kept.

use std::future::Future;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use conduit_core::{
    import_rusty_conduit_switch_toml, Proxy, SwitchTomlImport, UpstreamPasswordSource,
};
use notify::{RecursiveMode, Watcher};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Shortest poll / coalescing window.
pub const MIN_DEBOUNCE_MS: u64 = 250;
/// Longest poll / coalescing window.
pub const MAX_DEBOUNCE_MS: u64 = 10_000;
/// A burst of events is coalesced for at most this many windows after its first event.
pub const MAX_WAIT_WINDOWS: u32 = 4;

/// The poll window for a requested `debounce_ms`.
pub fn clamp_debounce(debounce_ms: u64) -> Duration {
    Duration::from_millis(debounce_ms.clamp(MIN_DEBOUNCE_MS, MAX_DEBOUNCE_MS))
}

/// What the watcher saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TomlWatchEvent {
    /// The file settled on new bytes.
    Changed(Vec<u8>),
    /// The file could not be read (reported once until it can be read again).
    Unreadable(String),
}

/// A running watcher. Dropping it (or calling [`TomlWatcherHandle::cancel`]) stops it.
#[derive(Debug)]
pub struct TomlWatcherHandle {
    token: CancellationToken,
    task: JoinHandle<()>,
}

impl TomlWatcherHandle {
    pub fn cancel(&self) {
        self.token.cancel();
    }

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

impl Drop for TomlWatcherHandle {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

/// Whether `event` touches the watched file (or the `..data` symlink a Kubernetes ConfigMap swaps).
fn is_relevant(event: &notify::Event, name: &OsString) -> bool {
    if matches!(event.kind, notify::EventKind::Access(_)) {
        return false;
    }
    event.paths.is_empty()
        || event
            .paths
            .iter()
            .any(|p| p.file_name().is_some_and(|n| n == name.as_os_str() || n == "..data"))
}

/// An OS watcher on `dir`, or `notify`'s polling watcher when OS events are unavailable.
fn start_watcher(dir: &Path, name: OsString, window: Duration, tx: mpsc::UnboundedSender<()>) -> notify::Result<Box<dyn Watcher + Send>> {
    let handler = move |res: notify::Result<notify::Event>| {
        if res.as_ref().map_or(true, |event| is_relevant(event, &name)) {
            let _ = tx.send(());
        }
    };
    let mut watcher: Box<dyn Watcher + Send> = match notify::recommended_watcher(handler.clone()) {
        Ok(w) => Box::new(w),
        Err(_) => Box::new(notify::PollWatcher::new(handler, notify::Config::default().with_poll_interval(window))?),
    };
    watcher.watch(dir, RecursiveMode::NonRecursive)?;
    Ok(watcher)
}

/// Watches `path`, calling `on_event` for every settled change. The first read counts as a
/// change, so a file edited while nothing watched it is still applied. `on_event` runs on the
/// watcher task; events that arrive meanwhile are coalesced into the next read.
pub fn spawn_toml_watcher<F, Fut>(path: PathBuf, debounce_ms: u64, mut on_event: F) -> TomlWatcherHandle
where
    F: FnMut(TomlWatchEvent) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let window = clamp_debounce(debounce_ms);
    let token = CancellationToken::new();
    let cancel = token.clone();
    let task = tokio::spawn(async move {
        let name = path.file_name().map(OsString::from).unwrap_or_default();
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let (tx, mut rx) = mpsc::unbounded_channel::<()>();
        // Without any watcher (the directory cannot be watched), tick every window instead.
        let _watcher = match start_watcher(&dir, name, window, tx.clone()) {
            Ok(w) => Some(w),
            Err(_) => {
                let ticker = cancel.clone();
                tokio::spawn(async move {
                    while !ticker.is_cancelled() {
                        tokio::time::sleep(window).await;
                        if tx.send(()).is_err() {
                            break;
                        }
                    }
                });
                None
            }
        };
        let mut last_bytes: Option<Vec<u8>> = None;
        let mut failing = false;
        let mut pending = true;
        loop {
            if !pending {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    ev = rx.recv() => if ev.is_none() { return },
                }
            }
            // Debounce: a quiet window, bounded by MAX_WAIT_WINDOWS after the first event.
            let deadline = tokio::time::Instant::now() + window * MAX_WAIT_WINDOWS;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(window) => break,
                    _ = tokio::time::sleep_until(deadline) => break,
                    ev = rx.recv() => if ev.is_none() { return },
                }
            }
            pending = false;
            while rx.try_recv().is_ok() {}
            match std::fs::read(&path) {
                Ok(bytes) => {
                    failing = false;
                    if last_bytes.as_ref() != Some(&bytes) {
                        last_bytes = Some(bytes.clone());
                        on_event(TomlWatchEvent::Changed(bytes)).await;
                    }
                }
                Err(e) => {
                    if !failing {
                        failing = true;
                        on_event(TomlWatchEvent::Unreadable(e.to_string())).await;
                    }
                }
            }
        }
    });
    TomlWatcherHandle { token, task }
}

/// A linked file folded into a Proxy.
#[derive(Debug, Clone)]
pub struct ExternalTomlMerge {
    pub proxy: Proxy,
    /// Import notes, for the Proxy's log.
    pub warnings: Vec<String>,
}

/// Folds an imported `rusty-conduit-switch` file into `current`: listeners, network, profiles,
/// routing, filter, `socks_block_web`, and logging come from the file; everything else stays.
/// A profile with no password source in the file keeps `current`'s vaulted password when the
/// names match. Inline passwords are dropped here (the extracted secrets are zeroized), never
/// stored.
pub fn merge_external_toml(current: &Proxy, imported: SwitchTomlImport) -> ExternalTomlMerge {
    let SwitchTomlImport { proxy: file, extracted_secrets, mut warnings } = imported;
    // The importer notes "moved to the Vault", which link mode does not do.
    warnings.retain(|w| !w.contains("inline password moved to the Vault"));
    let mut proxy = current.clone();
    proxy.listeners = file.listeners;
    proxy.network = file.network;
    proxy.routing = file.routing;
    proxy.filter = file.filter;
    proxy.socks_block_web = file.socks_block_web;
    proxy.logging = file.logging;
    proxy.profiles = file.profiles;
    for profile in &mut proxy.profiles {
        if profile.password.is_some() {
            continue;
        }
        let vaulted = current
            .profiles
            .iter()
            .find(|p| p.name == profile.name)
            .and_then(|p| match &p.password {
                Some(UpstreamPasswordSource::Vault(secret)) => Some(secret.clone()),
                _ => None,
            });
        if let Some(secret) = vaulted {
            profile.password = Some(UpstreamPasswordSource::Vault(secret));
        }
    }
    for secret in &extracted_secrets {
        let kept = proxy
            .profiles
            .iter()
            .any(|p| p.name == secret.profile_name && p.password.is_some());
        warnings.push(if kept {
            format!(
                "profile `{}`: the inline password in the linked file is ignored; the vaulted \
                 password is used",
                secret.profile_name
            )
        } else {
            format!(
                "profile `{}`: the inline password in the linked file is ignored; use \
                 `password_env` or `password_file`, or import the file to vault it",
                secret.profile_name
            )
        });
    }
    drop(extracted_secrets);
    ExternalTomlMerge { proxy, warnings }
}

/// Parses `text` as a `rusty-conduit-switch` file and folds it into `current`.
pub fn merge_external_toml_text(current: &Proxy, text: &str) -> Result<ExternalTomlMerge, String> {
    let imported = import_rusty_conduit_switch_toml(text, &current.name).map_err(|e| e.to_string())?;
    Ok(merge_external_toml(current, imported))
}

/// Reads the linked file at `path` and folds it into `current`.
pub fn read_external_toml(current: &Proxy, path: &Path) -> Result<ExternalTomlMerge, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    merge_external_toml_text(current, &text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use conduit_core::{ProxyId, SecretRef, SourceMode, UpstreamKind, UpstreamProfile};
    use tokio::sync::mpsc;
    use uuid::Uuid;

    const V1: &str = r#"
http_port = 3130
socks_port = 0

[profiles.corp]
type = "http"
host = "10.0.0.2"
port = 3128

[routing]
default = "direct"

[[routing.rules]]
name = "intranet"
host_wildcard = "*.corp.example"
target = "corp"
"#;

    fn temp_file(text: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("conduit-toml-watch-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn debounce_is_clamped() {
        assert_eq!(clamp_debounce(0), Duration::from_millis(250));
        assert_eq!(clamp_debounce(1_000), Duration::from_millis(1_000));
        assert_eq!(clamp_debounce(u64::MAX), Duration::from_millis(10_000));
    }

    #[test]
    fn merge_keeps_app_fields_and_vaulted_passwords() {
        let secret = SecretRef::new();
        let current = Proxy {
            id: ProxyId::new(),
            name: "linked".into(),
            autostart: true,
            enabled: false,
            source: SourceMode::ExternalToml { path: "/x.toml".into(), debounce_ms: 500 },
            profiles: vec![UpstreamProfile {
                name: "corp".into(),
                kind: UpstreamKind::Http,
                host: Some("old".into()),
                port: Some(1),
                username: None,
                password: Some(UpstreamPasswordSource::Vault(secret.clone())),
                bypass: Vec::new(),
                color: None,
            }],
            ..Proxy::default()
        };
        let text = format!("{V1}\n[profiles.other]\ntype = \"http\"\nhost = \"h\"\nport = 1\npassword = \"inline-canary\"\n");
        let merged = merge_external_toml_text(&current, &text).unwrap();
        let p = merged.proxy;
        assert_eq!((p.id, p.name.as_str(), p.autostart, p.enabled), (current.id, "linked", true, false));
        assert_eq!(p.source, current.source);
        assert_eq!(p.listeners.http_port, 3130);
        let corp = p.profiles.iter().find(|x| x.name == "corp").unwrap();
        assert_eq!(corp.host.as_deref(), Some("10.0.0.2"));
        assert_eq!(corp.password, Some(UpstreamPasswordSource::Vault(secret)));
        let other = p.profiles.iter().find(|x| x.name == "other").unwrap();
        assert_eq!(other.password, None);
        assert!(merged.warnings.iter().any(|w| w.contains("`other`") && w.contains("ignored")));
        assert!(!format!("{p:?}{:?}", merged.warnings).contains("inline-canary"));
    }

    #[test]
    fn merge_takes_socks_block_web_from_the_file() {
        let current = Proxy { socks_block_web: true, ..Proxy::default() };
        let text = format!("socks_block_web = true\n{V1}");
        let on = merge_external_toml_text(&Proxy::default(), &text).unwrap();
        assert!(on.proxy.socks_block_web);
        let off = merge_external_toml_text(&current, V1).unwrap();
        assert!(!off.proxy.socks_block_web, "the linked file has no socks_block_web");
    }

    #[test]
    fn invalid_text_is_an_error() {
        let err = merge_external_toml_text(&Proxy::default(), "http_port = [").unwrap_err();
        assert!(err.contains("rusty-conduit-switch"), "{err}");
    }

    async fn wait(rx: &mut mpsc::UnboundedReceiver<TomlWatchEvent>) -> TomlWatchEvent {
        tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn watcher_reports_settled_changes_and_unreadable_files() {
        let path = temp_file(V1);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let handle = spawn_toml_watcher(path.clone(), 0, move |event| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(event);
            }
        });
        // The first settled read is a change.
        assert_eq!(wait(&mut rx).await, TomlWatchEvent::Changed(V1.as_bytes().to_vec()));

        // A burst of saves is applied once, with the last bytes.
        std::fs::write(&path, "a = 1\n").unwrap();
        std::fs::write(&path, "a = 22\n").unwrap();
        assert_eq!(wait(&mut rx).await, TomlWatchEvent::Changed(b"a = 22\n".to_vec()));

        std::fs::remove_file(&path).unwrap();
        assert!(matches!(wait(&mut rx).await, TomlWatchEvent::Unreadable(_)));
        std::fs::write(&path, "a = 333\n").unwrap();
        assert_eq!(wait(&mut rx).await, TomlWatchEvent::Changed(b"a = 333\n".to_vec()));

        handle.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !handle.is_finished() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    fn channel_watcher(path: PathBuf) -> (TomlWatcherHandle, mpsc::UnboundedReceiver<TomlWatchEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let handle = spawn_toml_watcher(path, 0, move |event| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(event);
            }
        });
        (handle, rx)
    }

    #[tokio::test]
    async fn watcher_sees_a_save_that_renames_over_the_file() {
        let path = temp_file(V1);
        let (handle, mut rx) = channel_watcher(path.clone());
        assert_eq!(wait(&mut rx).await, TomlWatchEvent::Changed(V1.as_bytes().to_vec()));
        let staged = path.with_file_name("config.toml.tmp");
        std::fs::write(&staged, "a = 4\n").unwrap();
        std::fs::rename(&staged, &path).unwrap();
        assert_eq!(wait(&mut rx).await, TomlWatchEvent::Changed(b"a = 4\n".to_vec()));
        handle.cancel();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn watcher_follows_a_configmap_data_symlink_swap() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("conduit-toml-watch-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("..v1")).unwrap();
        std::fs::write(dir.join("..v1/config.toml"), "a = 1\n").unwrap();
        symlink("..v1", dir.join("..data")).unwrap();
        symlink("..data/config.toml", dir.join("config.toml")).unwrap();
        let (handle, mut rx) = channel_watcher(dir.join("config.toml"));
        assert_eq!(wait(&mut rx).await, TomlWatchEvent::Changed(b"a = 1\n".to_vec()));
        // Kubernetes updates a ConfigMap by pointing `..data` at a new directory atomically.
        std::fs::create_dir_all(dir.join("..v2")).unwrap();
        std::fs::write(dir.join("..v2/config.toml"), "a = 2\n").unwrap();
        symlink("..v2", dir.join("..data_tmp")).unwrap();
        std::fs::rename(dir.join("..data_tmp"), dir.join("..data")).unwrap();
        assert_eq!(wait(&mut rx).await, TomlWatchEvent::Changed(b"a = 2\n".to_vec()));
        handle.cancel();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
