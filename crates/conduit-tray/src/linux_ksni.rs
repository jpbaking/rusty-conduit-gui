//! Linux tray backend using `ksni`, a pure-Rust D-Bus `StatusNotifierItem` client.
//!
//! A dedicated thread owns the D-Bus service, so callers need no async runtime. A missing bus
//! or watcher is reported as [`TrayHostStatus::Offline`] and retried, and never panics.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ksni::menu::{StandardItem, SubMenu};
use ksni::{Category, Handle, Icon, MenuItem, OfflineReason, Status, Tray, TrayMethods};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::backend::{ActionDispatcher, SharedHostStatus, TrayBackend, TrayError};
use crate::image::TrayImage;
use crate::model::{
    TrayAction, TrayHostStatus, TrayIconState, TrayMenuEntry, TrayMenuItem, TrayMenuModel,
    APP_TITLE,
};

const TRAY_ID: &str = "rusty-conduit-ssh";
/// How often a lost D-Bus connection is retried.
const RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// Upper limit for one D-Bus operation, so a stuck bus cannot block shutdown forever.
const DBUS_TIMEOUT: Duration = Duration::from_secs(3);

struct ConduitTray {
    model: TrayMenuModel,
    /// The app logo. Without one, the state icons from the desktop's theme are used.
    icon: Option<TrayImage>,
    dispatcher: ActionDispatcher,
    status: SharedHostStatus,
    watcher_missing: Arc<AtomicBool>,
}

// Dbusmenu treats `_` as a keyboard-accelerator marker, and `__` as a literal underscore.
fn escape_label(label: &str) -> String {
    label.replace('_', "__")
}

fn icon_name(icon: TrayIconState) -> &'static str {
    match icon {
        TrayIconState::Idle => "network-offline",
        TrayIconState::Connected => "network-transmit-receive",
        TrayIconState::Reconnecting => "view-refresh",
        TrayIconState::Attention => "dialog-warning",
        TrayIconState::Locked => "changes-prevent",
    }
}

fn sni_icon(image: &TrayImage) -> Icon {
    Icon {
        width: i32::try_from(image.width).unwrap_or(i32::MAX),
        height: i32::try_from(image.height).unwrap_or(i32::MAX),
        data: image.to_argb32(),
    }
}

fn sni_status(icon: TrayIconState) -> Status {
    match icon {
        TrayIconState::Attention | TrayIconState::Locked => Status::NeedsAttention,
        _ => Status::Active,
    }
}

fn standard_item(item: &TrayMenuItem) -> MenuItem<ConduitTray> {
    let action: TrayAction = item.action.clone();
    StandardItem {
        label: escape_label(&item.label),
        enabled: item.enabled,
        activate: Box::new(move |tray: &mut ConduitTray| {
            tray.dispatcher.dispatch(action.clone());
        }),
        ..Default::default()
    }
    .into()
}

fn label_item(label: &str) -> MenuItem<ConduitTray> {
    StandardItem {
        label: escape_label(label),
        enabled: false,
        ..Default::default()
    }
    .into()
}

fn submenu(label: &str, submenu: Vec<MenuItem<ConduitTray>>) -> MenuItem<ConduitTray> {
    SubMenu {
        label: escape_label(label),
        submenu,
        ..Default::default()
    }
    .into()
}

// Recursive, so a Proxy's `Mode ▸` renders as a submenu inside the Proxy's submenu.
fn entry_item(entry: &TrayMenuEntry) -> MenuItem<ConduitTray> {
    match entry {
        TrayMenuEntry::Item(item) => standard_item(item),
        TrayMenuEntry::Submenu(nested) => {
            submenu(&nested.label, nested.entries.iter().map(entry_item).collect())
        }
    }
}

fn build_menu(model: &TrayMenuModel) -> Vec<MenuItem<ConduitTray>> {
    let mut menu: Vec<MenuItem<ConduitTray>> = vec![
        label_item(&format!("{APP_TITLE} — {}", model.summary)),
        MenuItem::Separator,
    ];

    if model.proxies.is_empty() && model.tunnels.is_empty() {
        menu.push(label_item("No proxies or tunnels"));
    }
    if !model.proxies.is_empty() {
        menu.push(label_item("PROXIES"));
        for proxy in &model.proxies {
            menu.push(submenu(
                &proxy.label(),
                proxy.entries.iter().map(entry_item).collect(),
            ));
        }
    }
    if !model.tunnels.is_empty() {
        menu.push(label_item("TUNNELS"));
        for tunnel in &model.tunnels {
            menu.push(submenu(
                &tunnel.label(),
                tunnel.items.iter().map(standard_item).collect(),
            ));
        }
    }

    menu.push(MenuItem::Separator);
    menu.extend(model.global_items.iter().map(standard_item));
    menu
}

impl Tray for ConduitTray {
    fn id(&self) -> String {
        TRAY_ID.into()
    }

    fn category(&self) -> Category {
        Category::ApplicationStatus
    }

    fn title(&self) -> String {
        format!("{APP_TITLE} — {}", self.model.summary)
    }

    fn status(&self) -> Status {
        sni_status(self.model.icon)
    }

    fn icon_name(&self) -> String {
        // Hosts prefer a theme name over a pixmap, so leave it empty when there is a logo.
        if self.icon.is_some() {
            String::new()
        } else {
            icon_name(self.model.icon).into()
        }
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        self.icon.iter().map(sni_icon).collect()
    }

    /// Shown instead of the logo while the status is `NeedsAttention`.
    fn attention_icon_name(&self) -> String {
        if self.icon.is_some() {
            icon_name(TrayIconState::Attention).into()
        } else {
            String::new()
        }
    }

    /// The primary click opens the Manage Window; the menu stays on the secondary click.
    fn activate(&mut self, _x: i32, _y: i32) {
        self.dispatcher.dispatch(TrayAction::OpenManageWindow);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        build_menu(&self.model)
    }

    fn watcher_online(&self) {
        self.watcher_missing.store(false, Ordering::Release);
        self.status.set(TrayHostStatus::Online);
    }

    // Returning `true` keeps the service alive, so the icon registers when a watcher appears.
    fn watcher_offline(&self, _reason: OfflineReason) -> bool {
        self.watcher_missing.store(true, Ordering::Release);
        self.status.set(TrayHostStatus::Offline);
        true
    }
}

enum Command {
    Update(Box<TrayMenuModel>),
    Shutdown,
}

#[derive(Clone)]
struct Shared {
    status: SharedHostStatus,
    dispatcher: ActionDispatcher,
}

// Runs even if the worker panics, so callers never see a stale status or a hanging stream.
struct WorkerExit(Shared);

impl Drop for WorkerExit {
    fn drop(&mut self) {
        self.0.status.set(TrayHostStatus::Offline);
        self.0.dispatcher.close();
    }
}

async fn connect(
    model: &TrayMenuModel,
    icon: Option<&TrayImage>,
    shared: &Shared,
) -> Option<Handle<ConduitTray>> {
    let watcher_missing = Arc::new(AtomicBool::new(false));
    let tray = ConduitTray {
        model: model.clone(),
        icon: icon.cloned(),
        dispatcher: shared.dispatcher.clone(),
        status: shared.status.clone(),
        watcher_missing: Arc::clone(&watcher_missing),
    };
    match timeout(DBUS_TIMEOUT, tray.assume_sni_available(true).spawn()).await {
        Ok(Ok(handle)) => {
            // The runtime is single-threaded, so no callback can run between load and set.
            if !watcher_missing.load(Ordering::Acquire) {
                shared.status.set(TrayHostStatus::Online);
            }
            Some(handle)
        }
        Ok(Err(_)) | Err(_) => {
            shared.status.set(TrayHostStatus::Offline);
            None
        }
    }
}

async fn run(
    mut model: TrayMenuModel,
    icon: Option<TrayImage>,
    mut commands: mpsc::UnboundedReceiver<Command>,
    shared: Shared,
) {
    let mut handle: Option<Handle<ConduitTray>> = None;
    let mut next_attempt = tokio::time::Instant::now();

    loop {
        if handle.as_ref().is_some_and(Handle::is_closed) {
            handle = None;
            shared.status.set(TrayHostStatus::Offline);
        }
        if handle.is_none() && tokio::time::Instant::now() >= next_attempt {
            handle = connect(&model, icon.as_ref(), &shared).await;
            next_attempt = tokio::time::Instant::now() + RETRY_INTERVAL;
        }

        let command = tokio::select! {
            command = commands.recv() => command,
            () = tokio::time::sleep(RETRY_INTERVAL) => continue,
        };
        match command {
            Some(Command::Update(next)) => {
                model = *next;
                if let Some(active) = &handle {
                    let shown = model.clone();
                    let update = active.update(move |tray| tray.model = shown);
                    if matches!(timeout(DBUS_TIMEOUT, update).await, Ok(None)) {
                        handle = None;
                        shared.status.set(TrayHostStatus::Offline);
                    }
                }
            }
            Some(Command::Shutdown) | None => {
                if let Some(active) = handle {
                    let _ = timeout(DBUS_TIMEOUT, active.shutdown()).await;
                }
                return;
            }
        }
    }
}

/// The Linux tray. Dropping it also removes the icon.
pub struct KsniTrayBackend {
    commands: mpsc::UnboundedSender<Command>,
    shared: Shared,
    worker: Option<JoinHandle<()>>,
}

impl KsniTrayBackend {
    /// Starts the tray worker. This succeeds without D-Bus or a tray host: check
    /// [`TrayBackend::host_status`] for availability.
    ///
    /// `icon` is the app logo. Without it, the desktop theme's state icons are shown instead.
    pub fn spawn(initial: TrayMenuModel, icon: Option<TrayImage>) -> Result<Self, TrayError> {
        let (commands, receiver) = mpsc::unbounded_channel();
        let shared = Shared {
            status: SharedHostStatus::new(TrayHostStatus::Waiting),
            dispatcher: ActionDispatcher::default(),
        };
        let worker_shared = shared.clone();
        let worker = thread::Builder::new()
            .name("conduit-tray".into())
            .spawn(move || {
                let _exit = WorkerExit(worker_shared.clone());
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(run(initial, icon, receiver, worker_shared));
            })?;
        Ok(Self {
            commands,
            shared,
            worker: Some(worker),
        })
    }
}

impl TrayBackend for KsniTrayBackend {
    fn update(&self, model: TrayMenuModel) -> Result<(), TrayError> {
        self.commands
            .send(Command::Update(Box::new(model)))
            .map_err(|_| TrayError::Closed)
    }

    fn host_status(&self) -> TrayHostStatus {
        self.shared.status.get()
    }

    fn subscribe_actions(&self) -> mpsc::UnboundedReceiver<TrayAction> {
        self.shared.dispatcher.subscribe()
    }

    fn shutdown(mut self) {
        let _ = self.commands.send(Command::Shutdown);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for KsniTrayBackend {
    fn drop(&mut self) {
        let _ = self.commands.send(Command::Shutdown);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{TrayState, TunnelTrayItem};
    use conduit_core::TunnelId;
    use conduit_runtime::{ListenerInfo, SessionState};

    fn tunnel(name: &str) -> TunnelTrayItem {
        TunnelTrayItem {
            id: TunnelId::new(),
            name: name.into(),
            enabled: true,
            state: SessionState::Connected,
            linked: false,
            linked_to: Vec::new(),
        }
    }

    fn tunnels_model(tunnels: Vec<TunnelTrayItem>, vault_locked: bool) -> TrayMenuModel {
        TrayMenuModel::from_state(&TrayState { tunnels, vault_locked, ..TrayState::default() })
    }

    fn tray(model: TrayMenuModel) -> ConduitTray {
        ConduitTray {
            model,
            icon: None,
            dispatcher: ActionDispatcher::default(),
            status: SharedHostStatus::new(TrayHostStatus::Waiting),
            watcher_missing: Arc::new(AtomicBool::new(false)),
        }
    }

    #[test]
    fn ksni_logo_replaces_theme_icons_and_attention_uses_a_warning() {
        let model = tunnels_model(vec![tunnel("a")], false);
        let plain = tray(model.clone());
        assert_eq!(plain.icon_name(), "network-transmit-receive");
        assert!(plain.icon_pixmap().is_empty());
        assert!(plain.attention_icon_name().is_empty());

        let logo = TrayImage::new(1, 1, vec![10, 20, 30, 255]).unwrap();
        let branded = ConduitTray { icon: Some(logo), ..tray(model) };
        assert_eq!(branded.icon_name(), "", "a theme name would win over the logo");
        let pixmap = branded.icon_pixmap();
        assert_eq!((pixmap[0].width, pixmap[0].height), (1, 1));
        assert_eq!(pixmap[0].data, vec![255, 10, 20, 30]);
        assert_eq!(branded.attention_icon_name(), "dialog-warning");
    }

    #[test]
    fn ksni_activate_opens_the_manage_window_and_keeps_the_menu_secondary() {
        const { assert!(!ConduitTray::MENU_ON_ACTIVATE) };
        let mut icon = tray(tunnels_model(vec![tunnel("a")], false));
        let mut actions = icon.dispatcher.subscribe();
        icon.activate(0, 0);
        assert_eq!(actions.try_recv().ok(), Some(TrayAction::OpenManageWindow));
        assert!(actions.try_recv().is_err());
    }

    fn label(item: &MenuItem<ConduitTray>) -> &str {
        match item {
            MenuItem::Standard(i) => &i.label,
            MenuItem::SubMenu(i) => &i.label,
            _ => "",
        }
    }

    #[test]
    fn ksni_menu_matches_model_layout() {
        let model = tunnels_model(vec![tunnel("prod_eu")], true);
        let menu = build_menu(&model);
        let labels: Vec<&str> = menu.iter().map(label).collect();

        assert_eq!(
            labels,
            [
                "Rusty Conduit GUI — 0 proxies running · 0 tunnels need attention",
                "",
                "TUNNELS",
                "● prod__eu — Connected",
                "",
                "Start All",
                "Stop All",
                "Unlock Vault…",
                "Open Manage Window…",
                "Quit",
            ]
        );
        assert!(matches!(&menu[0], MenuItem::Standard(i) if !i.enabled));
    }

    #[test]
    fn ksni_menu_click_dispatches_action() {
        let prod = tunnel("prod");
        let id = prod.id;
        let model = tunnels_model(vec![prod], false);
        let menu = build_menu(&model);
        let mut tray = tray(model);
        let mut actions = tray.dispatcher.subscribe();

        let MenuItem::SubMenu(submenu) = &menu[3] else {
            panic!("expected a tunnel submenu");
        };
        let MenuItem::Standard(stop) = &submenu.submenu[0] else {
            panic!("expected a Stop item");
        };
        (stop.activate)(&mut tray);

        assert_eq!(actions.try_recv().unwrap(), TrayAction::StopTunnel(id));
    }

    #[test]
    fn ksni_empty_menu_shows_placeholder() {
        let menu = build_menu(&tunnels_model(Vec::new(), false));
        assert_eq!(label(&menu[2]), "No proxies or tunnels");
    }

    #[test]
    fn ksni_menu_nests_mode_submenu_inside_proxy() {
        use crate::model::ProxyTrayItem;
        use conduit_core::ProxyId;
        use conduit_runtime::ProxyState;

        let proxy_id = ProxyId::new();
        let state = TrayState {
            proxies: vec![ProxyTrayItem {
                id: proxy_id,
                name: "Work".into(),
                enabled: true,
                state: ProxyState::Running {
                    override_profile: None,
                    config_generation: 3,
                    restart_required: false,
                },
                listeners: vec![ListenerInfo {
                    role: "SOCKS4/4a/5".into(),
                    addr: "127.0.0.1:1080".parse().unwrap(),
                }],
                rule_count: 2,
                profiles: vec!["corp".into()],
            }],
            tunnels: vec![TunnelTrayItem {
                id: TunnelId::new(),
                name: "Bastion".into(),
                enabled: true,
                state: SessionState::Connected,
                linked: true,
                linked_to: vec!["Work".into()],
            }],
            ..TrayState::default()
        };
        let model = TrayMenuModel::from_state(&state);
        let menu = build_menu(&model);
        let labels: Vec<&str> = menu.iter().map(label).collect();
        assert_eq!(
            labels,
            [
                "Rusty Conduit GUI — 1 proxy running · 0 tunnels need attention",
                "",
                "PROXIES",
                "● Work — Running",
                "TUNNELS",
                "● Bastion — Connected",
                "",
                "Start All",
                "Stop All",
                "Open Manage Window…",
                "Quit",
            ]
        );

        let MenuItem::SubMenu(proxy) = &menu[3] else {
            panic!("expected a proxy submenu");
        };
        let MenuItem::SubMenu(mode) = &proxy.submenu[0] else {
            panic!("expected the nested Mode submenu");
        };
        assert_eq!(mode.label, "Mode");
        let mode_labels: Vec<&str> = mode.submenu.iter().map(label).collect();
        assert_eq!(mode_labels, ["✓ Auto Switch (2 rules)", "Force Direct", "Force corp"]);

        let MenuItem::Standard(force_corp) = &mode.submenu[2] else {
            panic!("expected Force corp");
        };
        let mut tray = tray(model);
        let mut actions = tray.dispatcher.subscribe();
        (force_corp.activate)(&mut tray);
        assert_eq!(
            actions.try_recv().unwrap(),
            TrayAction::SetProxyOverride { id: proxy_id, profile: Some("corp".into()) }
        );
    }

    #[test]
    fn ksni_watcher_callbacks_track_host_status() {
        let tray = tray(tunnels_model(Vec::new(), false));

        assert!(tray.watcher_offline(OfflineReason::No));
        assert_eq!(tray.status.get(), TrayHostStatus::Offline);
        assert!(tray.watcher_missing.load(Ordering::Acquire));

        tray.watcher_online();
        assert_eq!(tray.status.get(), TrayHostStatus::Online);
        assert!(!tray.watcher_missing.load(Ordering::Acquire));
    }

    #[test]
    fn ksni_icon_maps_every_state() {
        assert_eq!(icon_name(TrayIconState::Attention), "dialog-warning");
        assert!(matches!(
            sni_status(TrayIconState::Locked),
            Status::NeedsAttention
        ));
        assert!(matches!(sni_status(TrayIconState::Idle), Status::Active));
    }
}
