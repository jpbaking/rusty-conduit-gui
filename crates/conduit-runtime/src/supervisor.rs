//! The shared supervisor loop and link helpers used by `TunnelManager`.
//!
//! Secrets are read from the vault on every connect attempt and are not kept between attempts,
//! so locking the vault also stops future reconnects.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use conduit_core::{AuthMethod, EngineConfig, HostKeyLookup, KnownHostsStore, SessionProfile};
use conduit_openssh::{render_known_hosts, OpenSshError, SupervisorHop};
use conduit_ssh::{
    ChannelPolicy, HopAuth, HopSpec, ReverseError, ScopedAgent, SignAudit, SignAuditFn, SshError,
};
use conduit_vault::{import_key, Vault, VaultError};
use rusty_conduit_engine::logging::AccessLogConfig;
use tokio::sync::mpsc;
use tokio::time::{sleep, Instant};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::backoff::Backoff;
use crate::logs::LogRingBuffer;
use crate::reverse::ReverseForward;
use crate::state::{HostKeyPrompt, ListenerInfo, SessionState, StateCell};

/// Queued inbound reverse channels per connection.
pub(crate) const REVERSE_CHANNEL_CAPACITY: usize = 64;
/// Backstop for noticing a dead chain if no disconnect event arrives.
pub(crate) const LIVENESS_POLL: Duration = Duration::from_secs(1);
/// A session has two forward ports, so a third pick is always different.
pub(crate) const SOCKS_PORT_ATTEMPTS: usize = 3;

pub(crate) type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub(crate) type SharedVault = Arc<RwLock<Vault>>;
pub(crate) type SharedListeners = Arc<Mutex<Vec<ListenerInfo>>>;

/// Why a connect attempt or session setup failed, classified by what must happen next.
#[derive(Debug)]
pub(crate) enum LinkError {
    /// The vault must be unlocked first.
    Locked,
    /// An unknown host key needs a user decision.
    HostKey(HostKeyPrompt),
    /// Retrying could lock an account or bypass trust. Halt until the user acts.
    Attention(String),
    /// Retrying cannot help.
    Fatal(String),
    /// Safe to retry with backoff.
    Transient { reason: String, network: bool },
}

/// Messages from the manager to a running session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Control {
    ApproveHostKey,
    RejectHostKey,
    /// Replace the connection now (used after system wake).
    Recycle,
}

/// The connection a supervisor manages.
pub(crate) trait Link: Send {
    fn connect(&mut self) -> BoxFut<'_, Result<(), LinkError>>;
    /// Resolves with a reason once the current connection is gone.
    fn lost(&mut self) -> BoxFut<'_, String>;
    /// Drops the current connection. Listeners stay bound.
    fn disconnect(&mut self) -> BoxFut<'_, ()>;
    /// Stops everything in the graceful shutdown order.
    fn shutdown(self: Box<Self>) -> BoxFut<'static, ()>;
}

pub(crate) fn halt_state(error: LinkError) -> SessionState {
    match error {
        LinkError::Locked => SessionState::Locked,
        LinkError::Attention(reason) => SessionState::NeedsAttention { reason },
        LinkError::HostKey(prompt) => SessionState::NeedsAttention {
            reason: format!("unexpected host key prompt for {}", prompt.hop_id),
        },
        LinkError::Fatal(reason) | LinkError::Transient { reason, .. } => {
            SessionState::Failed { reason }
        }
    }
}

pub(crate) fn describe(state: &SessionState) -> String {
    match state {
        SessionState::NeedsAttention { reason } => format!("needs attention: {reason}"),
        SessionState::Failed { reason } => format!("failed: {reason}"),
        SessionState::Locked => "vault is locked".into(),
        _ => "stopped".into(),
    }
}

enum ConnectionEnd {
    Lost(String),
    Recycle,
    Stop,
}

/// The reconnect loop. Returns the terminal state; the caller performs the shutdown.
pub(crate) async fn supervise(
    link: &mut dyn Link,
    cell: &StateCell,
    control: &mut mpsc::UnboundedReceiver<Control>,
    cancel: &CancellationToken,
    mut backoff: Backoff,
    no_reconnect: bool,
    logs: &LogRingBuffer,
) -> SessionState {
    loop {
        let attempt = tokio::select! {
            biased;
            () = cancel.cancelled() => return SessionState::Stopped,
            attempt = link.connect() => attempt,
        };
        match attempt {
            Ok(()) => {
                drain(control);
                cell.set(SessionState::Connected);
                logs.push("connected");
                let since = Instant::now();
                let end = wait_for_end(link, control, cancel).await;
                if matches!(end, ConnectionEnd::Stop) {
                    return SessionState::Stopped;
                }
                link.disconnect().await;
                backoff.on_disconnected(since.elapsed());
                match end {
                    ConnectionEnd::Lost(reason) => {
                        logs.push(&format!("connection lost: {reason}"));
                        if no_reconnect {
                            return SessionState::Failed {
                                reason: format!("connection lost: {reason}"),
                            };
                        }
                        let network = false;
                        if let Some(stop) =
                            wait_to_retry(&mut backoff, network, cell, control, cancel).await
                        {
                            return stop;
                        }
                    }
                    ConnectionEnd::Recycle => {
                        logs.push("recycling connection after system wake");
                        cell.set(SessionState::Reconnecting {
                            attempt: backoff.attempt().max(1),
                            next_retry_secs: 0,
                        });
                    }
                    ConnectionEnd::Stop => unreachable!("returned above"),
                }
            }
            Err(LinkError::HostKey(prompt)) => {
                logs.push(&format!(
                    "unknown host key on {}:{}: {} {}",
                    prompt.host, prompt.port, prompt.algorithm, prompt.sha256
                ));
                drain(control);
                cell.set(SessionState::AwaitingHostKey(prompt));
                match wait_for_decision(control, cancel).await {
                    Decision::Approved => {
                        cell.set(SessionState::Starting);
                    }
                    Decision::Rejected => {
                        return SessionState::NeedsAttention {
                            reason: "host key rejected".into(),
                        };
                    }
                    Decision::Stop => return SessionState::Stopped,
                }
            }
            Err(LinkError::Transient { reason, network }) => {
                logs.push(&format!("connect failed: {reason}"));
                if no_reconnect {
                    return SessionState::Failed { reason };
                }
                if let Some(stop) =
                    wait_to_retry(&mut backoff, network, cell, control, cancel).await
                {
                    return stop;
                }
            }
            // Never retried: these could lock an account or bypass host-key trust.
            Err(error) => return halt_state(error),
        }
    }
}

/// Discards requests that were queued for a connection that no longer exists.
fn drain(control: &mut mpsc::UnboundedReceiver<Control>) {
    while control.try_recv().is_ok() {}
}

async fn wait_for_end(
    link: &mut dyn Link,
    control: &mut mpsc::UnboundedReceiver<Control>,
    cancel: &CancellationToken,
) -> ConnectionEnd {
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return ConnectionEnd::Stop,
            message = control.recv() => match message {
                Some(Control::Recycle) => return ConnectionEnd::Recycle,
                Some(_) => {}
                None => return ConnectionEnd::Stop,
            },
            reason = link.lost() => return ConnectionEnd::Lost(reason),
        }
    }
}

enum Decision {
    Approved,
    Rejected,
    Stop,
}

async fn wait_for_decision(
    control: &mut mpsc::UnboundedReceiver<Control>,
    cancel: &CancellationToken,
) -> Decision {
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Decision::Stop,
            message = control.recv() => match message {
                Some(Control::ApproveHostKey) => return Decision::Approved,
                Some(Control::RejectHostKey) => return Decision::Rejected,
                Some(Control::Recycle) => {}
                None => return Decision::Stop,
            },
        }
    }
}

/// Publishes the retry state and waits. Returns a state only if the session must stop.
async fn wait_to_retry(
    backoff: &mut Backoff,
    network: bool,
    cell: &StateCell,
    control: &mut mpsc::UnboundedReceiver<Control>,
    cancel: &CancellationToken,
) -> Option<SessionState> {
    let delay = backoff.next_delay();
    cell.set(if network {
        SessionState::WaitingForNetwork
    } else {
        SessionState::Reconnecting {
            attempt: backoff.attempt(),
            next_retry_secs: delay.as_millis().div_ceil(1000) as u64,
        }
    });
    let timer = sleep(delay);
    tokio::pin!(timer);
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Some(SessionState::Stopped),
            message = control.recv() => match message {
                Some(Control::Recycle) => return None,
                Some(_) => {}
                None => return Some(SessionState::Stopped),
            },
            () = &mut timer => return None,
        }
    }
}

/// Maps an SSH failure to what the supervisor must do.
pub(crate) fn classify(error: SshError) -> LinkError {
    match error {
        SshError::HostKeyUnknown {
            hop_index,
            hop_id,
            host,
            port,
            algorithm,
            sha256,
            public_key_openssh,
        } => LinkError::HostKey(HostKeyPrompt {
            hop_index,
            hop_id,
            host,
            port,
            algorithm,
            sha256,
            public_key_openssh,
        }),
        error @ (SshError::AuthFailed { .. } | SshError::HostKeyChanged { .. }) => {
            LinkError::Attention(error.to_string())
        }
        error @ SshError::InvalidChain(_) => LinkError::Fatal(error.to_string()),
        SshError::Connect {
            hop_index,
            hop_id,
            host,
            port,
            detail,
        } => {
            let network = hop_index == 0 && is_network_failure(&detail);
            let error = SshError::Connect {
                hop_index,
                hop_id,
                host,
                port,
                detail,
            };
            LinkError::Transient {
                reason: error.to_string(),
                network,
            }
        }
        other => LinkError::Transient {
            reason: other.to_string(),
            network: false,
        },
    }
}

fn is_network_failure(detail: &str) -> bool {
    let detail = detail.to_ascii_lowercase();
    ["name resolution failed", "network is unreachable", "no route to host"]
        .iter()
        .any(|needle| detail.contains(needle))
}

pub(crate) fn classify_reverse(error: ReverseError) -> LinkError {
    match error {
        ReverseError::Duplicate(_) => LinkError::Fatal(error.to_string()),
        ReverseError::Request { .. } => LinkError::Transient {
            reason: error.to_string(),
            network: false,
        },
    }
}

pub(crate) fn vault_error(error: VaultError) -> LinkError {
    match error {
        VaultError::Locked => LinkError::Locked,
        other => LinkError::Attention(format!("cannot read vault secret: {other}")),
    }
}

/// `true` when starting this session must read the vault.
pub(crate) fn needs_secrets(profile: &SessionProfile) -> bool {
    let hop_secret = profile.hops.iter().any(|hop| {
        hop.host
            .auth
            .iter()
            .any(|m| matches!(m, AuthMethod::Key { .. } | AuthMethod::Password { .. }))
    });
    hop_secret || profile.mitm.as_ref().is_some_and(|m| m.ca.is_some())
}

/// Resolves one auth method. Returns `None` for a method this engine does not provide.
fn resolve_auth(vault: &Vault, method: &AuthMethod) -> Result<Option<HopAuth>, LinkError> {
    match method {
        AuthMethod::Key { key } => {
            let material = vault.get_secret(&key.to_string()).map_err(vault_error)?;
            let text = std::str::from_utf8(&material)
                .map_err(|_| LinkError::Attention(format!("key {key} is not valid text")))?;
            let (private, _) = import_key(text, None).map_err(vault_error)?;
            Ok(Some(HopAuth::Key(Arc::new(private))))
        }
        AuthMethod::Password { secret } => {
            let material = vault.get_secret(&secret.to_string()).map_err(vault_error)?;
            let text = std::str::from_utf8(&material)
                .map_err(|_| LinkError::Attention(format!("secret {secret} is not valid text")))?;
            Ok(Some(HopAuth::Password(Zeroizing::new(text.to_owned()))))
        }
        // `conduit-core` stores no answer references yet, so no saved answers can be sent.
        AuthMethod::KeyboardInteractive { .. } => {
            Ok(Some(HopAuth::KeyboardInteractive(Vec::new())))
        }
        // The system agent is never used, and this is not a login credential.
        AuthMethod::SystemAgentOptIn => Ok(None),
    }
}

/// Builds the hop list from the vault. `last_policy` applies to the final hop.
pub(crate) fn resolve_hops(
    profile: &SessionProfile,
    vault: &Vault,
    last_policy: ChannelPolicy,
) -> Result<Vec<HopSpec>, LinkError> {
    let last = profile.hops.len().saturating_sub(1);
    let mut last_policy = Some(last_policy);
    profile
        .hops
        .iter()
        .enumerate()
        .map(|(index, hop)| {
            let mut auth = Vec::with_capacity(hop.host.auth.len());
            for method in &hop.host.auth {
                if let Some(resolved) = resolve_auth(vault, method)? {
                    auth.push(resolved);
                }
            }
            let policy = if index == last {
                last_policy.take().unwrap_or_default()
            } else {
                ChannelPolicy::default()
            };
            Ok(HopSpec {
                hop_id: hop.hop_id.clone(),
                host: hop.host.host.clone(),
                port: hop.host.port,
                user: hop.host.user.clone(),
                auth,
                policy,
            })
        })
        .collect()
}

/// One audit log line for a signature by a hop's isolated login agent (OpenSSH engine). Holds
/// public metadata only, never key material or the signed data.
fn audit_line(event: &SignAudit) -> String {
    format!(
        "[agent-audit] hop={} fingerprint={} algorithm={} data_len={} result={}",
        event.hop_id,
        event.key_sha256,
        event.algorithm,
        event.data_len,
        if event.allowed { "allowed" } else { "refused" },
    )
}

/// Access-log settings: no `rule` / `profile` / `upstream` fields (there is no user-visible
/// routing); each record is tagged with its `direction` by the logger clones.
pub(crate) fn access_log_config(cfg: &EngineConfig) -> AccessLogConfig {
    AccessLogConfig::new(
        cfg.log_level,
        cfg.log_format,
        cfg.http_access_log.clone(),
        cfg.socks_log.clone(),
    )
    .with_routing_fields(false)
}

/// Describes the reverse listeners bound on the target host.
///
/// `forwards` and `bound` start in the same order, because the relay binds all or nothing. The
/// role comes from the configured ports, since one port serving both is multiplexed.
pub(crate) fn remote_listener_info(
    cfg: &conduit_core::ReverseConfig,
    forwards: &[ReverseForward],
    bound: &[(String, u32)],
) -> Vec<ListenerInfo> {
    forwards
        .iter()
        .zip(bound)
        .map(|(forward, (address, port))| {
            let configured = forward.remote.port();
            let role = match (configured == cfg.reverse_http_port, configured == cfg.reverse_socks_port) {
                (true, true) => "multiplexed HTTP/HTTPS + SOCKS4/4a/5",
                (true, false) => "HTTP/HTTPS",
                (false, true) => "SOCKS4/4a/5",
                (false, false) => "reverse proxy",
            };
            let ip = address.parse().unwrap_or(forward.remote.ip());
            let port = u16::try_from(*port).unwrap_or(configured);
            ListenerInfo { role: role.to_string(), addr: SocketAddr::new(ip, port) }
        })
        .collect()
}

/// Maps an `ssh` failure to what the supervisor must do.
pub(crate) fn classify_openssh(error: OpenSshError) -> LinkError {
    match error {
        // Never retried: these could lock an account or bypass host-key trust. Every hop was
        // pinned before `ssh` started, so an "unknown" key here is a trust failure too.
        error @ (OpenSshError::AuthFailed(_)
        | OpenSshError::HostKeyChanged(_)
        | OpenSshError::HostKeyUnknown(_)) => LinkError::Attention(error.to_string()),
        error @ OpenSshError::BinaryUnsupported(_) => LinkError::Fatal(error.to_string()),
        OpenSshError::Io(io) if is_setup_failure(io.kind()) => {
            LinkError::Fatal(format!("OpenSSH session setup failed: {io}"))
        }
        error => LinkError::Transient {
            reason: error.to_string(),
            network: false,
        },
    }
}

/// A local setup problem that retrying cannot fix, such as a bad config or a missing worker.
fn is_setup_failure(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind::{InvalidData, InvalidInput, NotFound, PermissionDenied};
    matches!(kind, InvalidData | InvalidInput | NotFound | PermissionDenied)
}

/// When a hop cannot be written to `known_hosts`, returns a copy of `store` for the host-key
/// probe. A pin without a usable public key is marked unapproved there, so a matching key
/// prompts (and records the key) while a different key is still a hard "changed" stop.
pub(crate) fn probe_store(store: &KnownHostsStore, profile: &SessionProfile) -> Option<KnownHostsStore> {
    let mut scratch = store.clone();
    let mut incomplete = false;
    for hop in &profile.hops {
        let (hop_id, host, port) = (hop.hop_id.as_str(), hop.host.host.as_str(), hop.host.port);
        if !render_known_hosts(store, &[(hop_id, host, port)]).is_empty() {
            continue;
        }
        incomplete = true;
        if let Some(pin) = store.get(hop_id, host, port) {
            let mut pin = pin.clone();
            pin.approved = false;
            scratch.insert(
                HostKeyLookup {
                    hop_id: hop_id.to_string(),
                    host: host.to_string(),
                    port,
                },
                pin,
            );
        }
    }
    incomplete.then_some(scratch)
}

/// Builds the supervisor's hop list from the vault. Each hop's keys go in its own scoped agent.
pub(crate) fn supervisor_hops(
    profile: &SessionProfile,
    vault: &Vault,
    logs: &LogRingBuffer,
) -> Result<Vec<SupervisorHop>, LinkError> {
    profile
        .hops
        .iter()
        .map(|hop| {
            let mut keys = Vec::new();
            let mut password = None;
            for method in &hop.host.auth {
                match resolve_auth(vault, method)? {
                    // The comment is visible to the agent client, so vault names stay out of it.
                    Some(HopAuth::Key(private)) => keys.push((private, String::new())),
                    Some(HopAuth::Password(secret)) => {
                        password.get_or_insert(secret);
                    }
                    _ => {}
                }
            }
            let agent = (!keys.is_empty()).then(|| {
                let sink = logs.clone();
                let audit: SignAuditFn =
                    Arc::new(move |event: &SignAudit| sink.push(&audit_line(event)));
                Arc::new(ScopedAgent::seal(hop.hop_id.clone(), keys, Some(audit)))
            });
            Ok(SupervisorHop {
                hop_id: hop.hop_id.clone(),
                host: hop.host.host.clone(),
                port: hop.host.port,
                user: hop.host.user.clone(),
                password,
                agent,
            })
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    /// Shared controls and counters for a scripted link.
    #[derive(Default)]
    pub(crate) struct Script {
        pub(crate) outcomes: Mutex<VecDeque<Result<(), LinkError>>>,
        pub(crate) connects: AtomicUsize,
        pub(crate) disconnects: AtomicUsize,
        pub(crate) shutdowns: AtomicUsize,
        pub(crate) lose: Notify,
    }

    impl Script {
        pub(crate) fn new(outcomes: Vec<Result<(), LinkError>>) -> Arc<Self> {
            Arc::new(Self {
                outcomes: Mutex::new(outcomes.into()),
                ..Self::default()
            })
        }

        pub(crate) fn connects(&self) -> usize {
            self.connects.load(Ordering::SeqCst)
        }
    }

    pub(crate) struct ScriptLink(pub(crate) Arc<Script>);

    impl Link for ScriptLink {
        fn connect(&mut self) -> BoxFut<'_, Result<(), LinkError>> {
            Box::pin(async move {
                self.0.connects.fetch_add(1, Ordering::SeqCst);
                let next = self.0.outcomes.lock().unwrap().pop_front();
                match next {
                    Some(outcome) => outcome,
                    None => std::future::pending().await,
                }
            })
        }

        fn lost(&mut self) -> BoxFut<'_, String> {
            Box::pin(async move {
                self.0.lose.notified().await;
                "scripted loss".to_string()
            })
        }

        fn disconnect(&mut self) -> BoxFut<'_, ()> {
            Box::pin(async move {
                self.0.disconnects.fetch_add(1, Ordering::SeqCst);
            })
        }

        fn shutdown(self: Box<Self>) -> BoxFut<'static, ()> {
            Box::pin(async move {
                self.0.shutdowns.fetch_add(1, Ordering::SeqCst);
            })
        }
    }

    pub(crate) fn transient() -> Result<(), LinkError> {
        Err(LinkError::Transient {
            reason: "refused".into(),
            network: false,
        })
    }

    pub(crate) fn host_key() -> HostKeyPrompt {
        HostKeyPrompt {
            hop_index: 0,
            hop_id: "hop".into(),
            host: "example.test".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            sha256: "SHA256:abc".into(),
            public_key_openssh: Some("ssh-ed25519 AAAAtest".into()),
        }
    }

    /// Yields virtual time until `check` passes.
    pub(crate) async fn until(mut check: impl FnMut() -> bool) {
        for _ in 0..2_000 {
            if check() {
                return;
            }
            sleep(Duration::from_millis(5)).await;
        }
        panic!("condition not reached");
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use crate::events::EventBus;
    use std::sync::atomic::Ordering;
    use tokio::task::JoinHandle;
    use uuid::Uuid;

    struct Harness {
        script: Arc<Script>,
        cell: Arc<StateCell>,
        control: mpsc::UnboundedSender<Control>,
        cancel: CancellationToken,
        task: JoinHandle<SessionState>,
    }

    fn spawn(outcomes: Vec<Result<(), LinkError>>, no_reconnect: bool) -> Harness {
        let script = Script::new(outcomes);
        let cell = Arc::new(StateCell::new(Uuid::new_v4(), EventBus::default()));
        cell.set(SessionState::Starting);
        let (control, mut receiver) = mpsc::unbounded_channel();
        let cancel = CancellationToken::new();
        let task = {
            let (script, cell, cancel) = (Arc::clone(&script), Arc::clone(&cell), cancel.clone());
            tokio::spawn(async move {
                let mut link = ScriptLink(script);
                let backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(8));
                let logs = LogRingBuffer::new(32);
                supervise(
                    &mut link,
                    &cell,
                    &mut receiver,
                    &cancel,
                    backoff,
                    no_reconnect,
                    &logs,
                )
                .await
            })
        };
        Harness {
            script,
            cell,
            control,
            cancel,
            task,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn auth_failure_halts_after_one_attempt() {
        let h = spawn(vec![Err(classify(SshError::AuthFailed {
            hop_index: 0,
            hop_id: "a".into(),
            detail: "password rejected".into(),
        }))], false);
        let state = h.task.await.unwrap();
        assert!(matches!(state, SessionState::NeedsAttention { .. }));
        sleep(Duration::from_secs(120)).await;
        assert_eq!(h.script.connects(), 1, "bad credentials must never be retried");
    }

    #[tokio::test(start_paused = true)]
    async fn changed_host_key_halts_during_reconnect() {
        let changed = SshError::HostKeyChanged {
            hop_index: 0,
            hop_id: "a".into(),
            host: "h".into(),
            port: 22,
            algorithm: "ssh-ed25519".into(),
            expected_sha256: "SHA256:old".into(),
            sha256: "SHA256:new".into(),
        };
        let h = spawn(vec![Ok(()), Err(classify(changed))], false);
        until(|| h.cell.get() == SessionState::Connected).await;
        h.script.lose.notify_one();
        let state = h.task.await.unwrap();
        assert!(matches!(state, SessionState::NeedsAttention { .. }));
        assert_eq!(h.script.connects(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn transient_failures_retry_with_growing_delay() {
        let h = spawn(vec![transient(), transient(), Ok(())], false);
        until(|| h.script.connects() == 2).await;
        until(|| {
            matches!(
                h.cell.get(),
                SessionState::Reconnecting {
                    attempt: 2,
                    next_retry_secs: 2
                }
            )
        })
        .await;
        until(|| h.cell.get() == SessionState::Connected).await;
        assert_eq!(h.script.connects(), 3);
        h.cancel.cancel();
        assert_eq!(h.task.await.unwrap(), SessionState::Stopped);
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_resets_only_after_stable_connection() {
        let h = spawn(vec![transient(), transient(), Ok(()), transient()], false);
        until(|| h.cell.get() == SessionState::Connected).await;
        sleep(Duration::from_secs(6)).await;
        h.script.lose.notify_one();
        until(|| {
            matches!(
                h.cell.get(),
                SessionState::Reconnecting {
                    attempt: 1,
                    next_retry_secs: 1
                }
            )
        })
        .await;
        h.cancel.cancel();
        h.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn backoff_keeps_growing_after_short_connection() {
        let h = spawn(vec![transient(), transient(), Ok(())], false);
        until(|| h.cell.get() == SessionState::Connected).await;
        h.script.lose.notify_one();
        until(|| {
            matches!(
                h.cell.get(),
                SessionState::Reconnecting {
                    attempt: 3,
                    next_retry_secs: 4
                }
            )
        })
        .await;
        h.cancel.cancel();
        h.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn no_reconnect_fails_on_first_loss() {
        let h = spawn(vec![Ok(())], true);
        until(|| h.cell.get() == SessionState::Connected).await;
        h.script.lose.notify_one();
        assert!(matches!(
            h.task.await.unwrap(),
            SessionState::Failed { .. }
        ));
        assert_eq!(h.script.connects(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn host_key_approval_retries_without_backoff() {
        let h = spawn(vec![Err(LinkError::HostKey(host_key())), Ok(())], false);
        until(|| matches!(h.cell.get(), SessionState::AwaitingHostKey(_))).await;
        sleep(Duration::from_secs(60)).await;
        assert_eq!(h.script.connects(), 1, "must wait for the user");
        h.control.send(Control::ApproveHostKey).unwrap();
        until(|| h.cell.get() == SessionState::Connected).await;
        assert_eq!(h.script.connects(), 2);
        h.cancel.cancel();
        h.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn host_key_rejection_halts() {
        let h = spawn(vec![Err(LinkError::HostKey(host_key()))], false);
        until(|| matches!(h.cell.get(), SessionState::AwaitingHostKey(_))).await;
        h.control.send(Control::RejectHostKey).unwrap();
        assert!(matches!(
            h.task.await.unwrap(),
            SessionState::NeedsAttention { .. }
        ));
        assert_eq!(h.script.connects(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn recycle_replaces_a_live_connection_immediately() {
        let h = spawn(vec![Ok(()), Ok(())], false);
        until(|| h.cell.get() == SessionState::Connected).await;
        h.control.send(Control::Recycle).unwrap();
        until(|| h.script.connects() == 2).await;
        assert_eq!(h.script.disconnects.load(Ordering::SeqCst), 1);
        until(|| h.cell.get() == SessionState::Connected).await;
        h.cancel.cancel();
        h.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn network_failure_waits_for_network() {
        let h = spawn(
            vec![Err(classify(SshError::Connect {
                hop_index: 0,
                hop_id: "a".into(),
                host: "h".into(),
                port: 22,
                detail: "name resolution failed: no such host".into(),
            }))],
            false,
        );
        until(|| h.cell.get() == SessionState::WaitingForNetwork).await;
        h.cancel.cancel();
        assert_eq!(h.task.await.unwrap(), SessionState::Stopped);
    }

    #[test]
    fn audit_line_survives_redaction_and_reports_the_outcome() {
        let mut event = SignAudit {
            hop_id: "hop-1".into(),
            key_sha256: "SHA256:abc".into(),
            algorithm: "ssh-ed25519".into(),
            data_len: 32,
            allowed: true,
        };
        let logs = LogRingBuffer::new(4);
        logs.push(&audit_line(&event));
        event.allowed = false;
        logs.push(&audit_line(&event));
        let lines = logs.query(None);
        assert_eq!(
            lines[0].text,
            "[agent-audit] hop=hop-1 fingerprint=SHA256:abc algorithm=ssh-ed25519 data_len=32 result=allowed"
        );
        assert!(lines[1].text.ends_with("result=refused"));
    }

    #[test]
    fn classify_openssh_never_retries_trust_or_auth_failures() {
        for error in [
            OpenSshError::AuthFailed("denied".into()),
            OpenSshError::HostKeyChanged("changed".into()),
            OpenSshError::HostKeyUnknown("unknown".into()),
        ] {
            assert!(matches!(classify_openssh(error), LinkError::Attention(_)));
        }
        assert!(matches!(
            classify_openssh(OpenSshError::BinaryUnsupported("old".into())),
            LinkError::Fatal(_)
        ));
        assert!(matches!(
            classify_openssh(OpenSshError::Io(std::io::ErrorKind::NotFound.into())),
            LinkError::Fatal(_)
        ));
        assert!(matches!(
            classify_openssh(OpenSshError::Io(std::io::ErrorKind::AddrInUse.into())),
            LinkError::Transient { .. }
        ));
        assert!(matches!(
            classify_openssh(OpenSshError::ProcessExited("exit 255".into())),
            LinkError::Transient { .. }
        ));
    }

    #[test]
    fn remote_listener_info_names_roles_by_configured_port() {
        let cfg = conduit_core::ReverseConfig {
            reverse_http_port: 8080,
            reverse_socks_port: 1080,
            ..conduit_core::ReverseConfig::default()
        };
        let forward = |remote: &str| ReverseForward {
            remote: remote.parse().unwrap(),
            local: "127.0.0.1:50000".parse().unwrap(),
        };
        let forwards = [forward("127.0.0.1:8080"), forward("127.0.0.1:1080")];
        let bound = [("127.0.0.1".to_string(), 8080), ("127.0.0.1".to_string(), 1080)];
        let info = remote_listener_info(&cfg, &forwards, &bound);
        assert_eq!(info[0].role, "HTTP/HTTPS");
        assert_eq!(info[0].addr, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(info[1].role, "SOCKS4/4a/5");

        let mux = conduit_core::ReverseConfig { reverse_socks_port: 8080, ..cfg };
        let info = remote_listener_info(&mux, &forwards[..1], &bound[..1]);
        assert_eq!(info[0].role, "multiplexed HTTP/HTTPS + SOCKS4/4a/5");
    }

    #[test]
    fn probe_store_demotes_only_pins_without_a_usable_key() {
        use conduit_core::{HostKeyRecord, HostProfile, Timestamp};
        let hop = |id: &str| conduit_core::HopEntry {
            hop_id: id.into(),
            host: HostProfile {
                host: "h".into(),
                port: 22,
                ..Default::default()
            },
            ..Default::default()
        };
        let record = |key: Option<&str>| HostKeyRecord {
            algorithm: "ssh-ed25519".into(),
            fingerprint_sha256: "SHA256:abc".into(),
            first_seen: Timestamp(1),
            approved: true,
            public_key_openssh: key.map(str::to_string),
        };
        let lookup = |id: &str| HostKeyLookup {
            hop_id: id.into(),
            host: "h".into(),
            port: 22,
        };
        let mut store = KnownHostsStore::default();
        store.insert(lookup("full"), record(Some("ssh-ed25519 AAAA")));
        let complete = SessionProfile {
            hops: vec![hop("full")],
            ..Default::default()
        };
        assert!(probe_store(&store, &complete).is_none());

        store.insert(lookup("legacy"), record(None));
        let mixed = SessionProfile {
            hops: vec![hop("full"), hop("legacy"), hop("absent")],
            ..Default::default()
        };
        let scratch = probe_store(&store, &mixed).unwrap();
        assert!(scratch.get("full", "h", 22).unwrap().approved);
        assert!(!scratch.get("legacy", "h", 22).unwrap().approved);
        assert!(scratch.get("absent", "h", 22).is_none());
        assert!(store.get("legacy", "h", 22).unwrap().approved, "the real store is unchanged");
    }

    #[test]
    fn classify_routes_each_failure() {
        assert!(matches!(
            classify(SshError::HostKeyUnknown {
                hop_index: 1,
                hop_id: "b".into(),
                host: "h".into(),
                port: 22,
                algorithm: "ssh-ed25519".into(),
                sha256: "SHA256:x".into(),
                public_key_openssh: None,
            }),
            LinkError::HostKey(HostKeyPrompt { hop_index: 1, .. })
        ));
        assert!(matches!(
            classify(SshError::InvalidChain("x".into())),
            LinkError::Fatal(_)
        ));
        assert!(matches!(
            classify(SshError::Timeout {
                hop_index: 0,
                hop_id: "a".into()
            }),
            LinkError::Transient { network: false, .. }
        ));
        // A failure past the first hop says nothing about the local network.
        assert!(matches!(
            classify(SshError::Connect {
                hop_index: 1,
                hop_id: "b".into(),
                host: "h".into(),
                port: 22,
                detail: "Network is unreachable".into(),
            }),
            LinkError::Transient { network: false, .. }
        ));
    }
}
