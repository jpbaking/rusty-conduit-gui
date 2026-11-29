//! Connects the tray to the app: Proxy and Tunnel state flows to the menu, and menu picks flow
//! to the [`AppController`] and the Manage Window.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use conduit_core::TunnelStartMode;
use conduit_runtime::ProxyState;
use conduit_tray::{
    ProxyTrayItem, TrayAction, TrayBackend, TrayError, TrayHostStatus, TrayMenuModel, TrayState,
    TunnelTrayItem,
};
use tauri::{AppHandle, Emitter, Manager, Runtime};
use tokio::sync::broadcast::error::RecvError;
use tokio::time::Instant;

use crate::controller::{AppController, AppError};
use crate::window::{
    deliver_ui_event, open_or_focus_manage_window, ShellState, UiEvent, EVENT_TRAY_STATUS, MAIN_WINDOW,
};

/// How long to wait at login for a panel to register `StatusNotifierWatcher`.
pub const HOST_WAIT: Duration = Duration::from_secs(10);
/// How often the host is checked during that wait.
const HOST_POLL: Duration = Duration::from_millis(250);
/// How often tray host availability is rechecked after the login wait. The menu itself is
/// rebuilt only after a config, vault, Proxy, or Tunnel change.
const REFRESH_INTERVAL: Duration = Duration::from_secs(2);
/// A second Quit within this time confirms the first.
const QUIT_CONFIRM_WINDOW: Duration = Duration::from_secs(10);
/// Longest a quit waits for Proxies and Tunnels to stop.
const QUIT_STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// What the bridge needs from the desktop shell. Tests supply a recording fake.
pub trait ShellActions: Send + Sync + 'static {
    fn open_manage_window(&self);
    /// Opens the Manage Window and delivers `event` to it.
    fn show_ui_event(&self, event: UiEvent);
    fn copy_to_clipboard(&self, text: &str) -> Result<(), String>;
    fn tray_availability_changed(&self, available: bool);
    /// Stops Proxies and Tunnels and exits the app.
    fn quit(&self);
}

/// Requires a second Quit while anything runs, so a stray click cannot drop tunnels.
#[derive(Debug, Default)]
pub struct QuitGuard {
    asked_at: Mutex<Option<Instant>>,
}

impl QuitGuard {
    /// Whether to quit now. Otherwise the user must be asked.
    fn should_quit(&self, needs_confirmation: bool, now: Instant) -> bool {
        let mut asked_at = self.asked_at.lock().unwrap_or_else(PoisonError::into_inner);
        if !needs_confirmation {
            *asked_at = None;
            return true;
        }
        match asked_at.take() {
            Some(previous) if now.duration_since(previous) <= QUIT_CONFIRM_WINDOW => true,
            _ => {
                *asked_at = Some(now);
                false
            }
        }
    }
}

/// What the tray shows for the current state. Proxies and Tunnels are sorted by name so the
/// menu order stays stable.
pub fn current_state(controller: &AppController) -> TrayState {
    let vault = controller.vault_status();
    // Before a vault exists there is nothing to unlock.
    let vault_locked = vault.initialized && !vault.unlocked;

    let proxies = controller.list_proxies().unwrap_or_else(|error| {
        eprintln!("tray could not list proxies: {error}");
        Vec::new()
    });
    let running: HashSet<uuid::Uuid> = proxies
        .iter()
        .filter(|p| matches!(p.snapshot.state, ProxyState::Running { .. }))
        .map(|p| p.profile.id.as_uuid())
        .collect();
    let mut proxies: Vec<ProxyTrayItem> = proxies
        .into_iter()
        .map(|view| ProxyTrayItem {
            id: view.profile.id,
            name: view.profile.name.clone(),
            enabled: view.profile.enabled,
            state: view.snapshot.state,
            listeners: view.snapshot.listeners,
            rule_count: crate::controller::import_export::rule_count(&view.profile.routing),
            profiles: view.profile.profiles.into_iter().map(|p| p.name).collect(),
        })
        .collect();
    proxies.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.as_uuid().cmp(&b.id.as_uuid())));

    let tunnels = controller.list_tunnels().unwrap_or_else(|error| {
        eprintln!("tray could not list tunnels: {error}");
        Vec::new()
    });
    let mut tunnels: Vec<TunnelTrayItem> = tunnels
        .into_iter()
        .map(|view| TunnelTrayItem {
            id: view.profile.id,
            name: view.profile.name,
            enabled: view.profile.enabled,
            state: view.snapshot.state,
            linked: matches!(view.profile.start_mode, TunnelStartMode::Linked),
            linked_to: view
                .used_by
                .into_iter()
                .filter(|user| running.contains(&user.id))
                .map(|user| user.name)
                .collect(),
        })
        .collect();
    tunnels.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.as_uuid().cmp(&b.id.as_uuid())));

    TrayState { proxies, tunnels, vault_locked }
}

/// The menu for the current state.
pub fn current_model(controller: &AppController) -> TrayMenuModel {
    TrayMenuModel::from_state(&current_state(controller))
}

fn report(action: &str, result: Result<(), AppError>) {
    if let Err(error) = result {
        eprintln!("tray {action} failed: {error}");
    }
}

/// Runs a shell call off the async workers, because creating a window can block.
async fn on_shell<S: ShellActions>(shell: &Arc<S>, work: impl FnOnce(&S) + Send + 'static) {
    let shell = Arc::clone(shell);
    if let Err(error) = tokio::task::spawn_blocking(move || work(&shell)).await {
        eprintln!("tray shell task failed: {error}");
    }
}

async fn copy_url<S: ShellActions>(shell: &Arc<S>, url: String) {
    let writer = Arc::clone(shell);
    let text = url.clone();
    let copied = tokio::task::spawn_blocking(move || writer.copy_to_clipboard(&text)).await;
    if !matches!(copied, Ok(Ok(()))) {
        on_shell(shell, move |s| s.show_ui_event(UiEvent::ClipboardFallback { url })).await;
    }
}

/// Opens the log drawer for a Proxy or Tunnel (their ids never collide).
async fn view_logs<S: ShellActions>(shell: &Arc<S>, session_id: uuid::Uuid) {
    on_shell(shell, move |s| s.show_ui_event(UiEvent::ViewLogs { session_id })).await;
}

/// Carries out one tray menu pick.
pub async fn handle_action<S: ShellActions>(
    controller: &AppController,
    shell: &Arc<S>,
    quit: &QuitGuard,
    action: TrayAction,
) {
    match action {
        TrayAction::CopyHttpUrl { url, .. } | TrayAction::CopySocksUrl { url, .. } => {
            copy_url(shell, url).await;
        }
        TrayAction::StartProxy(id) => report("start proxy", controller.start_proxy(id).await),
        TrayAction::StopProxy(id) => report("stop proxy", controller.stop_proxy(id).await),
        TrayAction::RestartProxy(id) => {
            report("restart proxy", controller.restart_proxy(id).await);
        }
        TrayAction::SetProxyOverride { id, profile } => report(
            "set proxy mode",
            controller.set_proxy_override(id, profile).await.map(|_| ()),
        ),
        TrayAction::ViewProxyLogs(id) => view_logs(shell, id.as_uuid()).await,
        TrayAction::StartTunnel(id) => report("start tunnel", controller.start_tunnel(id).await),
        TrayAction::StopTunnel(id) => report("stop tunnel", controller.stop_tunnel(id).await),
        TrayAction::RestartTunnel(id) => {
            report("restart tunnel", controller.restart_tunnel(id).await);
        }
        TrayAction::ViewTunnelLogs(id) => view_logs(shell, id.as_uuid()).await,
        TrayAction::StartAll => controller.start_all_v2().await,
        TrayAction::StopAll => controller.stop_all_v2().await,
        TrayAction::UnlockVault => on_shell(shell, |s| s.show_ui_event(UiEvent::UnlockVault)).await,
        TrayAction::OpenManageWindow => on_shell(shell, |s| s.open_manage_window()).await,
        TrayAction::Quit => {
            let needs_confirmation = current_model(controller).quit_needs_confirmation;
            if quit.should_quit(needs_confirmation, Instant::now()) {
                shell.quit();
            } else {
                on_shell(shell, |s| s.show_ui_event(UiEvent::QuitConfirm)).await;
            }
        }
    }
}

/// Keeps the menu and tray availability current and serves menu picks until the runtime ends.
///
/// `open_if_no_host` opens the Manage Window when the wait ends with no tray, for a launch
/// that started hidden. A host appearing later is picked up automatically.
pub async fn run_bridge<B, S>(
    controller: AppController,
    backend: Arc<B>,
    shell: Arc<S>,
    open_if_no_host: bool,
) where
    B: TrayBackend + ?Sized,
    S: ShellActions,
{
    let mut actions = backend.subscribe_actions();
    let mut actions_open = true;
    let mut proxy_events = controller.subscribe_proxy_events();
    let mut proxy_events_open = true;
    let mut tunnel_events = controller.subscribe_tunnel_events();
    let mut tunnel_events_open = true;
    let mut changes = controller.subscribe_changes();
    let mut changes_open = true;
    // Set by anything that can change the menu; the menu is rebuilt only then.
    let mut dirty = true;
    let quit = Arc::new(QuitGuard::default());
    let deadline = Instant::now() + HOST_WAIT;
    let mut waiting = true;
    let mut available = true;
    let mut shown: Option<TrayMenuModel> = None;

    // The runtime is gone once both managers have dropped their event streams.
    while proxy_events_open || tunnel_events_open {
        let online = backend.host_status() == TrayHostStatus::Online;
        let wait_ended = waiting && (online || Instant::now() >= deadline);
        if wait_ended {
            waiting = false;
        }
        let now_available = online || waiting;
        if now_available != available {
            available = now_available;
            shell.tray_availability_changed(available);
        }
        if wait_ended && !online && open_if_no_host {
            on_shell(&shell, |s| s.open_manage_window()).await;
        }

        if dirty {
            dirty = false;
            let model = current_model(&controller);
            if shown.as_ref() != Some(&model) {
                match backend.update(model.clone()) {
                    Ok(()) => shown = Some(model),
                    Err(TrayError::Closed) => actions_open = false,
                    Err(error) => {
                        eprintln!("could not update the tray: {error}");
                        dirty = true;
                    }
                }
            }
        }

        let delay = if waiting { HOST_POLL } else { REFRESH_INTERVAL };
        tokio::select! {
            action = actions.recv(), if actions_open => match action {
                Some(action) => {
                    let (controller, shell, quit) =
                        (controller.clone(), Arc::clone(&shell), Arc::clone(&quit));
                    // A slow start or stop must not freeze the menu.
                    tokio::spawn(async move {
                        handle_action(&controller, &shell, &quit, action).await;
                    });
                }
                None => actions_open = false,
            },
            // Any Proxy or Tunnel change redraws the menu on the next pass.
            event = proxy_events.recv(), if proxy_events_open => {
                dirty = true;
                if matches!(event, Err(RecvError::Closed)) {
                    proxy_events_open = false;
                }
            }
            event = tunnel_events.recv(), if tunnel_events_open => {
                dirty = true;
                if matches!(event, Err(RecvError::Closed)) {
                    tunnel_events_open = false;
                }
            }
            changed = changes.changed(), if changes_open => {
                dirty = true;
                if changed.is_err() {
                    changes_open = false;
                }
            }
            () = tokio::time::sleep(delay) => {}
        }
    }
}

/// A backend for when no tray can be created. The app then uses its no-tray fallback.
struct NoTrayBackend;

impl TrayBackend for NoTrayBackend {
    fn update(&self, _model: TrayMenuModel) -> Result<(), TrayError> {
        Ok(())
    }

    fn host_status(&self) -> TrayHostStatus {
        TrayHostStatus::Offline
    }

    fn subscribe_actions(&self) -> tokio::sync::mpsc::UnboundedReceiver<TrayAction> {
        // The sender is dropped here, so the stream reports closed at once.
        tokio::sync::mpsc::unbounded_channel().1
    }

    fn shutdown(self) {}
}

#[cfg(target_os = "linux")]
fn platform_backend<R: Runtime>(
    app: &AppHandle<R>,
    initial: TrayMenuModel,
) -> Result<Arc<dyn TrayBackend>, String> {
    // The app logo, already decoded by Tauri, so the tray needs no image decoder of its own.
    let icon = app.default_window_icon().and_then(|icon| {
        conduit_tray::TrayImage::new(icon.width(), icon.height(), icon.rgba().to_vec())
    });
    conduit_tray::KsniTrayBackend::spawn(initial, icon)
        .map(|backend| Arc::new(backend) as Arc<dyn TrayBackend>)
        .map_err(|error| error.to_string())
}

#[cfg(not(target_os = "linux"))]
fn platform_backend<R: Runtime>(
    app: &AppHandle<R>,
    initial: TrayMenuModel,
) -> Result<Arc<dyn TrayBackend>, String> {
    crate::tray_tauri::TauriTrayBackend::spawn(app, &initial)
        .map(|backend| Arc::new(backend) as Arc<dyn TrayBackend>)
        .map_err(|error| error.to_string())
}

/// Creates this platform's tray. Failure is not fatal: the app runs with its no-tray fallback.
pub fn create_backend<R: Runtime>(app: &AppHandle<R>, initial: TrayMenuModel) -> Arc<dyn TrayBackend> {
    platform_backend(app, initial).unwrap_or_else(|error| {
        eprintln!("could not create the tray: {error}");
        Arc::new(NoTrayBackend)
    })
}

/// The OS clipboard. On Linux the owner must stay alive to keep serving what it copied.
#[derive(Default)]
pub struct SystemClipboard(Mutex<Option<arboard::Clipboard>>);

impl SystemClipboard {
    pub fn write(&self, text: &str) -> Result<(), String> {
        let mut slot = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
        }
        let Some(clipboard) = slot.as_mut() else {
            return Err("clipboard unavailable".into());
        };
        clipboard.set_text(text).map_err(|error| {
            // A later attempt reconnects instead of reusing a broken connection.
            *slot = None;
            error.to_string()
        })
    }
}

/// [`ShellActions`] for the real application.
pub struct TauriShell<R: Runtime> {
    app: AppHandle<R>,
    clipboard: SystemClipboard,
}

impl<R: Runtime> TauriShell<R> {
    pub fn new(app: AppHandle<R>) -> Self {
        Self { app, clipboard: SystemClipboard::default() }
    }
}

impl<R: Runtime> ShellActions for TauriShell<R> {
    fn open_manage_window(&self) {
        if let Err(error) = open_or_focus_manage_window(&self.app) {
            eprintln!("could not open the Manage Window: {error}");
        }
    }

    fn show_ui_event(&self, event: UiEvent) {
        self.open_manage_window();
        deliver_ui_event(&self.app, event);
    }

    fn copy_to_clipboard(&self, text: &str) -> Result<(), String> {
        self.clipboard.write(text)
    }

    fn tray_availability_changed(&self, available: bool) {
        self.app.state::<ShellState>().set_tray_available(available);
        let payload = serde_json::json!({ "tray_available": available });
        if let Err(error) = self.app.emit_to(MAIN_WINDOW, EVENT_TRAY_STATUS, payload) {
            eprintln!("could not report tray status: {error}");
        }
    }

    fn quit(&self) {
        quit_app(self.app.clone());
    }
}

/// Stops every Proxy and Tunnel, waiting a bounded time, then exits.
pub fn quit_app<R: Runtime>(app: AppHandle<R>) {
    tauri::async_runtime::spawn(async move {
        if let Some(controller) = app.try_state::<AppController>() {
            let controller = controller.inner().clone();
            if tokio::time::timeout(QUIT_STOP_TIMEOUT, controller.stop_all_v2()).await.is_err() {
                eprintln!("proxies or tunnels did not stop in time; exiting anyway");
            }
        }
        app.exit(0);
    });
}

#[cfg(test)]
mod tests {
    use conduit_tray::MockTrayBackend;
    use uuid::Uuid;

    use std::net::{IpAddr, Ipv4Addr};

    use conduit_core::{ListenerConfig, Proxy, ProxyId, Tunnel, TunnelId};

    use super::*;
    use crate::controller::test_support::{controller, hop, unlocked, TempDir};

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// A direct Proxy with an HTTP listener on a free loopback port.
    fn direct_proxy(name: &str) -> Proxy {
        Proxy {
            name: name.into(),
            listeners: ListenerConfig {
                bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
                http_port: free_port(),
                socks_port: 0,
                ..ListenerConfig::default()
            },
            ..Proxy::default()
        }
    }

    /// A Manual Tunnel to a closed loopback port.
    fn manual_tunnel(name: &str) -> Tunnel {
        Tunnel {
            name: name.into(),
            start_mode: TunnelStartMode::Manual { autostart: false },
            hops: vec![hop("", free_port(), Vec::new())],
            ..Tunnel::default()
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Call {
        Open,
        Ui(UiEvent),
        Copy(String),
        Available(bool),
        Quit,
    }

    #[derive(Default)]
    struct FakeShell {
        calls: Mutex<Vec<Call>>,
        clipboard_fails: bool,
    }

    impl FakeShell {
        fn failing_clipboard() -> Self {
            Self { clipboard_fails: true, ..Self::default() }
        }

        fn record(&self, call: Call) {
            self.calls.lock().unwrap().push(call);
        }

        fn calls(&self) -> Vec<Call> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl ShellActions for FakeShell {
        fn open_manage_window(&self) {
            self.record(Call::Open);
        }

        fn show_ui_event(&self, event: UiEvent) {
            self.record(Call::Ui(event));
        }

        fn copy_to_clipboard(&self, text: &str) -> Result<(), String> {
            self.record(Call::Copy(text.to_owned()));
            if self.clipboard_fails {
                Err("no focus".into())
            } else {
                Ok(())
            }
        }

        fn tray_availability_changed(&self, available: bool) {
            self.record(Call::Available(available));
        }

        fn quit(&self) {
            self.record(Call::Quit);
        }
    }

    async fn dispatch(shell: &Arc<FakeShell>, action: TrayAction) -> Vec<Call> {
        let dir = TempDir::new();
        let controller = controller(&dir);
        handle_action(&controller, shell, &QuitGuard::default(), action).await;
        shell.calls()
    }

    #[tokio::test]
    async fn tray_bridge_copy_success_opens_nothing() {
        let shell = Arc::new(FakeShell::default());
        let url = "socks5h://127.0.0.1:1080".to_owned();
        let action = TrayAction::CopySocksUrl { session_id: Uuid::new_v4(), url: url.clone() };
        assert_eq!(dispatch(&shell, action).await, vec![Call::Copy(url)]);
    }

    #[tokio::test]
    async fn tray_bridge_copy_failure_falls_back_to_the_window() {
        let shell = Arc::new(FakeShell::failing_clipboard());
        let url = "http://127.0.0.1:3128".to_owned();
        let action = TrayAction::CopyHttpUrl { session_id: Uuid::new_v4(), url: url.clone() };
        assert_eq!(
            dispatch(&shell, action).await,
            vec![Call::Copy(url.clone()), Call::Ui(UiEvent::ClipboardFallback { url })]
        );
    }

    #[tokio::test]
    async fn tray_bridge_window_actions_reach_the_shell() {
        for (action, expected) in [
            (TrayAction::UnlockVault, Call::Ui(UiEvent::UnlockVault)),
            (TrayAction::OpenManageWindow, Call::Open),
            (TrayAction::Quit, Call::Quit),
        ] {
            let shell = Arc::new(FakeShell::default());
            assert_eq!(dispatch(&shell, action).await, vec![expected]);
        }
    }

    #[tokio::test]
    async fn tray_bridge_tunnel_actions_reach_the_controller() {
        let dir = TempDir::new();
        let controller = controller(&dir);
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let saved = controller.upsert_tunnel(crate::controller::tunnels::tests::tunnel("t", closed)).unwrap();
        let shell = Arc::new(FakeShell::default());
        let quit = QuitGuard::default();

        for action in [
            TrayAction::StartTunnel(saved.id),
            TrayAction::RestartTunnel(saved.id),
            TrayAction::StopTunnel(saved.id),
            TrayAction::StartAll,
            TrayAction::StopAll,
            // An unknown Tunnel is reported, and must not panic.
            TrayAction::StopTunnel(TunnelId::new()),
        ] {
            handle_action(&controller, &shell, &quit, action).await;
        }
        assert!(shell.calls().is_empty());
        assert!(current_model(&controller).tunnels[0].status.starts_with("Stopped"));
    }

    #[test]
    fn tray_bridge_quit_guard_requires_a_prompt_second_click() {
        let start = Instant::now();
        let guard = QuitGuard::default();
        assert!(guard.should_quit(false, start));

        assert!(!guard.should_quit(true, start));
        assert!(guard.should_quit(true, start + Duration::from_secs(3)));

        assert!(!guard.should_quit(true, start));
        let late = start + QUIT_CONFIRM_WINDOW + Duration::from_secs(1);
        assert!(!guard.should_quit(true, late), "an expired request asks again");
    }

    #[tokio::test]
    async fn tray_bridge_model_hides_unlock_before_a_vault_exists() {
        let dir = TempDir::new();
        let model = current_model(&controller(&dir));
        assert!(!model.vault_locked);
        assert!(!model.global_items.iter().any(|i| i.action == TrayAction::UnlockVault));
    }

    #[tokio::test(start_paused = true)]
    async fn tray_bridge_no_host_falls_back_after_the_wait_and_recovers() {
        let dir = TempDir::new();
        let controller = controller(&dir);
        let backend = Arc::new(MockTrayBackend::new(TrayHostStatus::Offline));
        let shell = Arc::new(FakeShell::default());
        let bridge = tokio::spawn(run_bridge(controller, Arc::clone(&backend), Arc::clone(&shell), true));

        tokio::time::sleep(HOST_WAIT - Duration::from_secs(1)).await;
        assert!(shell.calls().is_empty(), "still inside the wait");
        assert_eq!(backend.update_count(), 1, "the menu is ready for a late host");

        tokio::time::sleep(Duration::from_secs(2)).await;
        for _ in 0..50 {
            if shell.calls().len() >= 2 {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(shell.calls(), vec![Call::Available(false), Call::Open]);

        backend.set_host_status(TrayHostStatus::Online);
        tokio::time::sleep(REFRESH_INTERVAL + Duration::from_millis(10)).await;
        assert_eq!(shell.calls().last(), Some(&Call::Available(true)));
        bridge.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn tray_bridge_online_host_never_triggers_the_fallback() {
        let dir = TempDir::new();
        let controller = controller(&dir);
        let backend = Arc::new(MockTrayBackend::new(TrayHostStatus::Online));
        let shell = Arc::new(FakeShell::default());
        let bridge = tokio::spawn(run_bridge(controller, Arc::clone(&backend), Arc::clone(&shell), true));

        tokio::time::sleep(HOST_WAIT * 2).await;
        assert!(shell.calls().is_empty());
        assert_eq!(backend.update_count(), 1, "an unchanged menu is not redrawn");
        bridge.abort();
    }

    #[tokio::test]
    async fn tray_bridge_routes_menu_clicks() {
        let dir = TempDir::new();
        let controller = controller(&dir);
        let backend = Arc::new(MockTrayBackend::default());
        let shell = Arc::new(FakeShell::default());
        let bridge = tokio::spawn(run_bridge(controller, Arc::clone(&backend), Arc::clone(&shell), false));

        while backend.update_count() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        backend.click(TrayAction::OpenManageWindow);
        for _ in 0..200 {
            if !shell.calls().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(shell.calls(), vec![Call::Open]);
        bridge.abort();
    }

    #[tokio::test]
    async fn tray_bridge_proxy_and_tunnel_logs_open_the_log_drawer() {
        let (proxy, tunnel) = (ProxyId::new(), TunnelId::new());
        for (action, id) in [
            (TrayAction::ViewProxyLogs(proxy), proxy.as_uuid()),
            (TrayAction::ViewTunnelLogs(tunnel), tunnel.as_uuid()),
        ] {
            let shell = Arc::new(FakeShell::default());
            assert_eq!(
                dispatch(&shell, action).await,
                vec![Call::Ui(UiEvent::ViewLogs { session_id: id })]
            );
        }
    }

    #[tokio::test]
    async fn tray_bridge_model_lists_proxies_and_tunnels() {
        let dir = TempDir::new();
        let controller = controller(&dir);
        controller.upsert_proxy(direct_proxy("work")).await.unwrap();
        controller.upsert_proxy(direct_proxy("lab")).await.unwrap();
        controller.upsert_tunnel(manual_tunnel("bastion")).unwrap();

        let model = current_model(&controller);
        let names: Vec<&str> = model.proxies.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["lab", "work"], "sorted by name");
        assert_eq!(model.proxies[0].label(), "○ lab — Stopped");
        assert_eq!(model.tunnels[0].label(), "○ bastion — Stopped");
        assert_eq!(model.summary, "0 proxies running · 0 tunnels need attention");
        assert!(model.global_items[0].enabled, "Start All has something to start");
    }

    #[tokio::test]
    async fn tray_bridge_proxy_actions_reach_the_controller() {
        let dir = TempDir::new();
        let controller = controller(&dir);
        let id = controller.upsert_proxy(direct_proxy("work")).await.unwrap().profile.id;
        let shell = Arc::new(FakeShell::default());
        let quit = QuitGuard::default();

        handle_action(&controller, &shell, &quit, TrayAction::StartProxy(id)).await;
        let model = current_model(&controller);
        assert_eq!(model.proxies[0].status, "Running");
        assert!(model.proxies[0].http_url.is_some());

        let force_direct = TrayAction::SetProxyOverride { id, profile: Some("direct".into()) };
        handle_action(&controller, &shell, &quit, force_direct).await;
        assert_eq!(
            controller.list_proxies().unwrap()[0].snapshot.override_profile.as_deref(),
            Some("direct")
        );

        let auto = TrayAction::SetProxyOverride { id, profile: None };
        handle_action(&controller, &shell, &quit, auto).await;
        assert_eq!(controller.list_proxies().unwrap()[0].snapshot.override_profile, None);

        handle_action(&controller, &shell, &quit, TrayAction::RestartProxy(id)).await;
        handle_action(&controller, &shell, &quit, TrayAction::StopProxy(id)).await;
        assert_eq!(current_model(&controller).proxies[0].status, "Stopped");

        // Unknown ids are reported, and must not panic.
        for action in [
            TrayAction::StartProxy(ProxyId::new()),
            TrayAction::SetProxyOverride { id: ProxyId::new(), profile: None },
            TrayAction::StartTunnel(TunnelId::new()),
            TrayAction::StopTunnel(TunnelId::new()),
            TrayAction::RestartTunnel(TunnelId::new()),
        ] {
            handle_action(&controller, &shell, &quit, action).await;
        }
        assert!(shell.calls().is_empty());
    }

    #[tokio::test]
    async fn tray_bridge_start_all_and_stop_all_cover_proxies() {
        let dir = TempDir::new();
        let controller = controller(&dir);
        controller.upsert_proxy(direct_proxy("work")).await.unwrap();
        let shell = Arc::new(FakeShell::default());
        let quit = QuitGuard::default();

        handle_action(&controller, &shell, &quit, TrayAction::StartAll).await;
        let model = current_model(&controller);
        assert_eq!(model.summary, "1 proxy running · 0 tunnels need attention");
        assert!(model.quit_needs_confirmation, "Quit asks while a Proxy runs");

        handle_action(&controller, &shell, &quit, TrayAction::StopAll).await;
        let model = current_model(&controller);
        assert_eq!(model.proxies[0].status, "Stopped");
        assert!(!model.quit_needs_confirmation);
    }

    #[tokio::test]
    async fn tray_bridge_redraws_on_proxy_events() {
        let dir = TempDir::new();
        let controller = controller(&dir);
        let id = controller.upsert_proxy(direct_proxy("work")).await.unwrap().profile.id;
        let backend = Arc::new(MockTrayBackend::default());
        let shell = Arc::new(FakeShell::default());
        let bridge = tokio::spawn(run_bridge(
            controller.clone(),
            Arc::clone(&backend),
            Arc::clone(&shell),
            false,
        ));

        while backend.update_count() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        controller.start_proxy(id).await.unwrap();
        // Well inside REFRESH_INTERVAL, so only the event can have triggered the redraw.
        for _ in 0..200 {
            let running = backend
                .last_model()
                .is_some_and(|m| m.proxies[0].status == "Running");
            if running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let model = backend.last_model().unwrap();
        assert_eq!(model.proxies[0].status, "Running");
        bridge.abort();
        controller.stop_all_v2().await;
    }

    #[tokio::test]
    async fn tray_bridge_redraws_on_vault_lock_without_runtime_events() {
        let dir = TempDir::new();
        let controller = unlocked(&dir).await;
        let backend = Arc::new(MockTrayBackend::default());
        let shell = Arc::new(FakeShell::default());
        let bridge = tokio::spawn(run_bridge(
            controller.clone(),
            Arc::clone(&backend),
            Arc::clone(&shell),
            false,
        ));

        while backend.update_count() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!backend.last_model().unwrap().vault_locked);
        controller.lock_vault();
        // Well inside REFRESH_INTERVAL, and locking raises no runtime event.
        for _ in 0..200 {
            if backend.last_model().is_some_and(|m| m.vault_locked) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(backend.last_model().unwrap().vault_locked);
        bridge.abort();
    }

    #[test]
    fn tray_bridge_no_tray_backend_reports_offline() {
        let backend = NoTrayBackend;
        assert_eq!(backend.host_status(), TrayHostStatus::Offline);
        let mut actions = backend.subscribe_actions();
        assert!(actions.try_recv().is_err());
    }
}
