//! Background Tokio controller bridging Slint UI + native `SystemTrayIcon` with `twine-core` and `twine-win`.

#![allow(clippy::wildcard_imports)]

mod auto_select;
mod connect;
mod extras;
mod features;
mod probe;
mod routing;
mod subscriptions;
mod ui_sync;

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use slint::{
    ComponentHandle, Image, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel,
    Weak,
};
use tokio::sync::{mpsc, watch};
use twine_core::builder::{
    BuildContext, ClashApiEndpoint, CompiledPreview, ExecutionPlan, LocalSocksEndpoint,
    TandemPlanner,
    singbox::{geo_compiled_tag, resolve_geo_ruleset_tag},
};
use twine_core::model::{
    AccentColor, AppSettings, AutoSelectGroup, AutoSelectIcon, AutoSelectListMode, CoreMode,
    DEFAULT_ADBLOCK_SRS_URL, DEFAULT_GEOIP_DAT_URL, DEFAULT_GEOIP_RU_SRS_URL,
    DEFAULT_GEOSITE_DAT_URL, DEFAULT_GEOSITE_PRIVATE_SRS_URL, DEFAULT_GEOSITE_RU_SRS_URL,
    GeoSources, InboundMode, Node, PingType, ProxyMode, ProxyPingMode, RoutingPreset,
    RoutingProfile, RoutingRule, RuleAction, RuleSetFormat, ServerSortOrder, SpeedTestProvider,
    Subscription, SubscriptionMeta, TunDnsMode, global_node_exclusion_key, is_lte_node,
    node_exclusion_key, parse_keywords,
};
use twine_core::parser::{
    fetch_subscription_url_with_timeout, parse_subscription, split_flag_code, split_info_nodes,
};
use twine_core::probe::{SpeedResult, probe_tcp_batch_with_cancel};
use twine_core::runtime::{
    CoreRunner, CoreState, ProcessEnumerator, RunningProcess, SystemProxyAdapter,
};
use twine_core::storage::{
    ConfigStore, JsonFileStore, LocalRuleAssetManager, extract_geoip_tag, extract_geosite_tag,
    geoip_to_srs_source_json, geosite_to_srs_source_json, list_geoip_tags, list_geosite_tags,
};
use twine_core::telemetry::{
    ActiveConnection, ClashApiClient, ConnectionsSnapshot, LogRingBuffer, LogSource,
    TrafficHistory, TrafficSample,
};
use twine_win::{
    CoreKind, ElevatedRunOutcome, ServiceIpcClient, WinCoreRunner, WinProcessEnumerator,
    WinSystemProxy, WinTrayIcon, app_data_dir, clean_network_traces, compile_ruleset_srs,
    copy_text_to_clipboard, decode_qr_from_file, decode_qr_from_screen,
    discover_installed_exe_paths, documents_dir, extract_exe_icon_rgba, find_cores_dir,
    install_service_elevated, install_service_elevated_with_cancel, pick_qr_image_file,
    probe_icmp_batch_with_cancel, probe_speed_provider_batched_with_cancel,
    probe_url_delay_batched_with_cancel, read_text_from_clipboard, scan_network_traces,
    spawn_proxy_guard, uninstall_service_elevated, validate_core_config,
};
use uuid::Uuid;

use crate::presets::{ROUTING_PRESET_TEMPLATES, build_profile_from_template};
use crate::qr_ui::render_qr_buffer;
use crate::rule_editor::{
    EntryKind, GeoCatalog, RuleEntryData, RuleSuggestionData, build_typed_suggestions,
    collect_entries, count_entries, parse_typed_entry, push_entry, remove_entry,
};
use crate::textures::{DialState, render_country_flag, render_dial_ticks};
use crate::tray::{TrayIconState, render_tray_icon_rgba};
use crate::{
    AppData, AppWindow, AssetItem, AutoSelectBtnItem, AutoSelectBtnRow, AutoSelectRowItem,
    ConnectionItem, ExclusionNodeItem, LogItem, NodeEditForm, NodeItem, NoticeItem, PoolServerItem,
    ProcessItem, RoutingPresetItem, RoutingProfileRow, RuleEntryItem, RuleItem, RuleSuggestionItem,
    SubEditItem, SubGroup, TrayApp, TrayNodeItem, TrayProfileItem,
};

/// Shared handle allowing the UI thread to cancel an active ping or speed test immediately.
pub type SharedCancelHandle = Arc<Mutex<Option<watch::Sender<bool>>>>;

/// Cooperative cancellation state shared between the UI callbacks and `Controller::connect()`.
#[derive(Debug, Default)]
pub struct ConnectCancelState {
    active: AtomicBool,
    cancelled: AtomicBool,
    notify: tokio::sync::Notify,
}

impl ConnectCancelState {
    /// Marks a new connection attempt as active and clears any prior cancellation flag.
    pub fn begin(&self) {
        self.cancelled.store(false, Ordering::Release);
        self.active.store(true, Ordering::Release);
    }

    /// Signals cancellation for the currently active connection attempt.
    ///
    /// Returns `true` if a connection attempt was active and has now been flagged for cancellation.
    pub fn request_cancel(&self) -> bool {
        if !self.active.load(Ordering::Acquire) {
            return false;
        }
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
        true
    }

    /// Returns `true` if cancellation has been requested for the active connection attempt.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Exposes the cancellation flag for blocking Win32 wait loops (e.g., elevated service setup).
    #[must_use]
    pub fn cancelled_flag(&self) -> &AtomicBool {
        &self.cancelled
    }

    /// Resolves as soon as cancellation is requested for the active connection attempt.
    pub async fn wait_cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            if self.cancelled.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    /// Clears active/cancelled state after a connection attempt finishes, fails, or rolls back.
    pub fn finish(&self) {
        self.active.store(false, Ordering::Release);
        self.cancelled.store(false, Ordering::Release);
    }
}

/// Shared handle allowing UI and tray callbacks to cancel an in-flight connection immediately,
/// bypassing the controller's command channel while `connect()` is awaiting.
pub type SharedConnectCancel = Arc<ConnectCancelState>;

/// Payload for creating or updating a routing profile from the UI.
#[derive(Debug)]
pub struct RoutingProfileForm {
    pub name: String,
    pub geosite_srs_url: String,
    pub geoip_srs_url: String,
    pub geosite_dat_url: String,
    pub geoip_dat_url: String,
}

/// Commands sent from Slint UI and System Tray callbacks into the background Tokio controller.
#[derive(Debug)]
pub enum UiCommand {
    ToggleConnect,
    CancelConnect,
    SelectNode(String),
    SetNodesFilter(String),
    SetTrayFilter(String),
    SetProxyMode(i32),
    SetCoreMode(i32),
    SetInboundMode(i32),
    SetTunDnsMode(i32),
    InstallService,
    UninstallService,
    RefreshServiceStatus,
    ScanNetworkTraces,
    CleanNetworkTraces,
    ImportInput(String),
    PasteImport,
    RefreshSubscription,
    RefreshSubById(String),
    ToggleSubCollapsed(String),
    ProbeTcpAll,
    ProbeUrlAll,
    ClearLogs,
    SetLogsSourceFilter(i32),
    CopyAllLogs,
    CopyConnectionText(String),
    SaveDiagnostics,
    DismissError,
    SetConnectionsFilter(String),
    CloseConnection(String),
    CloseAllConnections,
    OpenRoutingProfile(String),
    ActivateRoutingProfile(String),
    CreateRoutingProfile,
    InstallRoutingPreset(String),
    ResetRoutingProfileGeo(String),
    SaveRoutingProfile {
        id: String,
        form: RoutingProfileForm,
    },
    DeleteRoutingProfile(String),
    TogglePreset(String),
    ToggleFinalAction,
    CreateEmptyRule(i32),
    SelectRule(String),
    RenameRule {
        id: String,
        name: String,
    },
    SetRuleAction {
        id: String,
        action: i32,
    },
    SetRulesFilter(String),
    UpdateRuleEntryDraft {
        kind: String,
        draft: String,
    },
    AddRuleEntries {
        rule_id: String,
        kind: String,
        raw: String,
    },
    AddQuickRuleEntry {
        rule_id: String,
        kind: String,
        value: String,
    },
    RemoveRuleEntry {
        rule_id: String,
        kind: String,
        value: String,
    },
    AddRule {
        name: String,
        action: i32,
        matcher: i32,
        values: String,
    },
    ToggleRule(String),
    MoveRule {
        id: String,
        delta: i32,
    },
    DeleteRule(String),
    RefreshProcesses(String),
    DownloadAsset(String),
    RefreshRawPreview,
    ValidateRawPreview,
    CopyRawJson(i32),
    ThemeModeChanged(i32),
    WindowMaterialChanged(i32),
    AccentChanged(i32),
    CheckExitIp,
    ClearExitIp,
    ExitIpDone(Result<twine_core::probe::ExitIpInfo, String>),
    SetShowTrafficSparkline(bool),
    SetShowExitIpPill(bool),
    ToggleFavoriteNode {
        sub_id: String,
        node_id: String,
    },
    ToggleFavoritesCollapsed,
    TestRoute(String),
    QuickAddConnRule {
        kind: String,
        value: String,
        action: i32,
    },
    RefreshCommandPalette(String),
    RunCommandPalette(String),
    SetHighRefreshRate(bool),
    WindowVisibility(bool),
    SaveMixedPort(String),
    SetMinimizeToTray(bool),
    SaveSubscriptionUa(String),
    SetSendHwid(bool),
    SetServerSortOrder(i32),
    SetSubAutoUpdate(bool),
    SetSubAutoPing(bool),
    SetSubInterval(i32),
    SaveSubTimeout(String),
    SaveSubSettings {
        id: String,
        custom_name: String,
        custom_ua: String,
        send_hwid: bool,
        interval_idx: i32,
        timeout_secs: String,
        sort_idx: i32,
        auto_update_on_start: bool,
        auto_ping_on_start: bool,
        ping_type_idx: i32,
        ping_mode_idx: i32,
        ping_url: String,
        ping_concurrency: String,
        speed_provider_idx: i32,
        speed_with_ping_idx: i32,
    },
    SavePingDefaults {
        ping_type_idx: i32,
        ping_mode_idx: i32,
        ping_url: String,
        ping_concurrency: String,
        speed_provider_idx: i32,
        speed_with_ping: bool,
    },
    ToggleSubPinned(String),
    SpeedTestSubById(String),
    DeleteSubscription(String),
    ImportQrFile,
    ImportQrScreen,
    CopySubscriptionUrl(String),
    ExportSubscriptionQr(String),
    CloseQrModal,
    ProbeSubById(String),
    OpenSubscriptionSettings(String),
    RenameSubscription {
        id: String,
        name: String,
    },
    SetFragmentEnabled(bool),
    SetFragmentPackets(i32),
    SaveFragmentParams {
        length: String,
        interval: String,
        max_split: String,
    },
    SetNoiseEnabled(bool),
    SetNoiseType(i32),
    SetNoiseApply(i32),
    SaveNoiseParams {
        packet: String,
        delay: String,
    },
    SetGlobalAutoEnabled(bool),
    SetSubAutoEnabled {
        id: String,
        enabled: bool,
    },
    AddAutoGroup {
        scope_id: String,
    },
    DeleteAutoGroup {
        scope_id: String,
        group_id: String,
    },
    SaveAutoGroup {
        scope_id: String,
        group_id: String,
        name: String,
        icon_idx: i32,
        enabled: bool,
        mode_idx: i32,
        keywords: String,
    },
    LoadAutoGroupEditor {
        scope_id: String,
        group_id: String,
        filter: String,
    },
    ToggleAutoGroupKey {
        scope_id: String,
        group_id: String,
        key: String,
    },
    SetAllAutoGroupKeys {
        scope_id: String,
        group_id: String,
        list_all: bool,
        filter: String,
    },
    LoadSubExclusions {
        id: String,
        scope: i32,
        filter: String,
    },
    ToggleSubExclusion {
        id: String,
        scope: i32,
        key: String,
    },
    SetAllSubExclusions {
        id: String,
        scope: i32,
        exclude: bool,
        filter: String,
    },
    ProbeNodeById(String),
    ArchiveNode {
        sub_id: String,
        node_id: String,
    },
    CopyNodeAddress(String),
    SetAutostart(bool),
    SetStartMinimized(bool),
    SetAutoConnect(bool),
    SetDeepLinks(bool),
    CoreDroppedUnexpectedly,
    SetKillSwitch(bool),
    SetGlobalHotkey(bool),
    SaveDnsConfig {
        remote: String,
        direct: String,
        strategy_idx: i32,
    },
    RetestAutoGroup,
    OpenNodeEditor {
        sub_id: String,
        node_id: String,
    },
    SaveNodeEditor(NodeEditForm),
    DuplicateNode {
        sub_id: String,
        node_id: String,
    },
    CloseNodeEditor,
    OpenSubEditor(String),
    SaveSubEditor {
        id: String,
        url: String,
        content: String,
    },
    CloseSubEditor,
    ExportBackup,
    ImportBackup,
    ExportSettingsOnly,
    ImportSettingsOnly,
    ResetSettingsKeepData,
    FactoryResetAll,
    CheckUpdates,
    OpenUpdateUrl,
    DeepLinkImport(String),
    PowerResume,
    NetworkInterfaceChanged,
    // Internal non-blocking progress messages from background probe/speed tasks
    ProbeSubStart {
        gen_id: u64,
        sub_id: Uuid,
        total: usize,
        label: String,
    },
    ProbeTick {
        gen_id: u64,
        sub_id: Uuid,
        node_id: Uuid,
        ms: Option<u32>,
        done: usize,
        total: usize,
        label: String,
    },
    ProbeSubEnd {
        gen_id: u64,
        sub_id: Uuid,
    },
    ProbeAllDone {
        gen_id: u64,
        cancelled: bool,
    },
    SpeedTick {
        gen_id: u64,
        sub_id: Uuid,
        node_id: Uuid,
        speed: SpeedResult,
        ping_ms: Option<u32>,
        with_ping: bool,
        done: usize,
        total: usize,
    },
    SpeedDone {
        gen_id: u64,
        sub_id: Uuid,
        cancelled: bool,
    },
    Shutdown,
}

/// Shared runtime state managed strictly on the background Tokio actor task.
#[allow(clippy::struct_excessive_bools)]
pub struct Controller {
    ui: Weak<AppWindow>,
    tray: Weak<TrayApp>,
    win_tray: Arc<WinTrayIcon>,
    cmd_tx: mpsc::UnboundedSender<UiCommand>,
    window_visible: Arc<AtomicBool>,
    notice_gens: Arc<[AtomicU64; 5]>,
    toast_gen: Arc<AtomicU64>,
    dark_mode: bool,
    theme_mode: twine_core::model::ThemeMode,
    favorites_collapsed: bool,
    store: JsonFileStore,
    assets: LocalRuleAssetManager,
    sysproxy: WinSystemProxy,
    proxy_guard: Option<Child>,
    data_dir: PathBuf,
    cores_dir: Option<PathBuf>,
    runner: Option<Arc<WinCoreRunner>>,
    logs: Arc<Mutex<LogRingBuffer>>,
    traffic: Arc<Mutex<TrafficHistory>>,
    latest_connections: Arc<Mutex<Vec<ActiveConnection>>>,
    connections_filter: Arc<Mutex<String>>,
    logs_source_filter: i32,
    nodes_filter: String,
    tray_filter: String,
    active_clash_client: Option<ClashApiClient>,
    settings: AppSettings,
    subscriptions: Vec<Subscription>,
    routing_profiles: Vec<RoutingProfile>,
    editing_routing_id: Option<Uuid>,
    selected_rule_id: Option<Uuid>,
    rules_filter: String,
    cached_processes: Vec<RunningProcess>,
    known_process_paths: HashMap<String, PathBuf>,
    installed_paths_scanned: bool,
    geo_catalog: GeoCatalog,
    geo_catalog_loaded: bool,
    exe_icon_cache: Arc<Mutex<HashMap<String, IconRgba>>>,
    node_pings: HashMap<Uuid, PingStatus>,
    node_speeds: HashMap<Uuid, SpeedResult>,
    probe_cancel: SharedCancelHandle,
    connect_cancel: SharedConnectCancel,
    probe_gen: u64,
    last_probe_ui_sync: Instant,
    collapsed_subs: BTreeSet<Uuid>,
    refreshing_subs: BTreeSet<Uuid>,
    probing_subs: BTreeSet<Uuid>,
    speed_testing_subs: BTreeSet<Uuid>,
    sub_progress: HashMap<Uuid, (usize, usize)>,
    active_auto: Option<AutoSelectTarget>,
    auto_editor_filter: String,
    sub_excl_filter: String,
    downloading_assets: BTreeSet<String>,
    installing_presets: BTreeSet<String>,
    last_preview: Option<CompiledPreview>,
    active_engine_label: String,
    connected_at: Option<Instant>,
    last_tunnel_transition: Option<Instant>,
    last_power_resume: Option<Instant>,
    kill_switch_holding: bool,
    using_service: bool,
    service_running: bool,
    service_protocol_version: Option<u32>,
    service_xray_path: Option<PathBuf>,
    telemetry_shutdown: Option<watch::Sender<bool>>,
    last_log_push: Arc<Mutex<Instant>>,
}

impl Controller {
    /// Initializes persistent state, recovers any dirty system proxy from a prior crash,
    /// and prepares the Windows core runner.
    #[allow(clippy::too_many_lines)]
    pub fn initialize(
        ui: Weak<AppWindow>,
        tray: Weak<TrayApp>,
        win_tray: Arc<WinTrayIcon>,
        cmd_tx: mpsc::UnboundedSender<UiCommand>,
        probe_cancel: SharedCancelHandle,
        connect_cancel: SharedConnectCancel,
    ) -> Self {
        let data_dir = app_data_dir();
        let store = JsonFileStore::new(&data_dir);
        let assets = LocalRuleAssetManager::new(&data_dir);
        let sysproxy = WinSystemProxy::new(&data_dir);

        let logs = Arc::new(Mutex::new(LogRingBuffer::new()));
        let traffic = Arc::new(Mutex::new(TrafficHistory::default()));
        let latest_connections = Arc::new(Mutex::new(Vec::new()));
        let connections_filter = Arc::new(Mutex::new(String::new()));
        let window_visible = Arc::new(AtomicBool::new(true));
        let last_log_push = Arc::new(Mutex::new(Instant::now()));

        if let Err(err) = sysproxy.recover_if_dirty()
            && let Ok(mut buf) = logs.lock()
        {
            buf.push(
                LogSource::App,
                format!("System proxy recovery warning: {err}"),
            );
        }

        let (settings, subscriptions) = load_and_migrate_state(&store);
        let mut routing_profiles = store
            .load_routing_profiles()
            .unwrap_or_else(|_| vec![RoutingProfile::default()]);
        if routing_profiles.is_empty() {
            routing_profiles.push(RoutingProfile::default());
        }

        let on_log = make_log_notifier(&ui, &logs, &last_log_push, &window_visible);
        let (cores_dir, runner) = locate_runner(&logs, on_log, assets.rules_dir().to_path_buf());

        let editing_routing_id = settings
            .active_routing_profile_id
            .filter(|id| routing_profiles.iter().any(|p| p.id == *id))
            .or_else(|| routing_profiles.first().map(|p| p.id));

        let mut known_process_paths = HashMap::new();
        for profile in &routing_profiles {
            for (name, path) in &profile.process_icon_hints {
                if path.is_file() {
                    known_process_paths
                        .entry(name.to_ascii_lowercase())
                        .or_insert_with(|| path.clone());
                }
            }
        }

        let theme_mode = settings.resolved_theme_mode(twine_win::is_windows_dark_theme());
        let dark_mode = theme_mode.is_dark();
        let mut controller = Self {
            ui,
            tray,
            win_tray,
            cmd_tx,
            window_visible,
            notice_gens: Arc::new([
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ]),
            toast_gen: Arc::new(AtomicU64::new(0)),
            dark_mode,
            theme_mode,
            favorites_collapsed: false,
            store,
            assets,
            sysproxy,
            proxy_guard: None,
            data_dir,
            cores_dir,
            runner,
            logs,
            traffic,
            latest_connections,
            connections_filter,
            logs_source_filter: 0,
            nodes_filter: String::new(),
            tray_filter: String::new(),
            active_clash_client: None,
            settings,
            subscriptions,
            routing_profiles,
            editing_routing_id,
            selected_rule_id: None,
            rules_filter: String::new(),
            cached_processes: Vec::new(),
            known_process_paths,
            installed_paths_scanned: false,
            geo_catalog: GeoCatalog::default(),
            geo_catalog_loaded: false,
            exe_icon_cache: Arc::new(Mutex::new(HashMap::new())),
            node_pings: HashMap::new(),
            node_speeds: HashMap::new(),
            probe_cancel,
            connect_cancel,
            probe_gen: 0,
            last_probe_ui_sync: Instant::now(),
            collapsed_subs: BTreeSet::new(),
            refreshing_subs: BTreeSet::new(),
            probing_subs: BTreeSet::new(),
            speed_testing_subs: BTreeSet::new(),
            sub_progress: HashMap::new(),
            active_auto: None,
            auto_editor_filter: String::new(),
            sub_excl_filter: String::new(),
            downloading_assets: BTreeSet::new(),
            installing_presets: BTreeSet::new(),
            last_preview: None,
            active_engine_label: "Idle".to_owned(),
            connected_at: None,
            last_tunnel_transition: None,
            last_power_resume: None,
            kill_switch_holding: false,
            using_service: false,
            service_running: false,
            service_protocol_version: None,
            service_xray_path: None,
            telemetry_shutdown: None,
            last_log_push,
        };
        controller.sync_full_ui();
        controller.sync_routing_ui();
        controller.sync_assets_ui();
        controller.sync_settings_ui();
        controller.sync_extras_ui();
        controller.refresh_raw_preview();
        controller.probe_service_sync();
        controller
    }

    /// Runs the command event loop until [`UiCommand::Shutdown`] is received.
    pub async fn run(mut self, mut rx: mpsc::UnboundedReceiver<UiCommand>) {
        let startup_urls: Vec<String> = self
            .subscriptions
            .iter()
            .filter(|s| s.auto_update_on_start)
            .filter_map(|s| s.url.clone())
            .collect();
        for url in startup_urls {
            self.handle_import(&url).await;
        }
        if self.subscriptions.iter().any(|s| s.auto_ping_on_start) {
            self.handle_probe_tcp_all();
        }
        if self.settings.auto_connect_on_start && self.active_node().is_some() {
            self.connect().await;
        }

        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip the immediate first tick so startup doesn't duplicate auto-update.
        tick.tick().await;

        let mut auto_tick = tokio::time::interval(Duration::from_secs(3));
        auto_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = tick.tick() => {
                    self.run_due_subscription_updates().await;
                }
                _ = auto_tick.tick() => {
                    if self.connected_at.is_some() {
                        self.check_tunnel_liveness().await;
                    }
                    if self.window_visible.load(Ordering::Relaxed)
                        && self.is_connected()
                        && self.active_auto.is_some()
                    {
                        self.refresh_auto_now_label().await;
                    }
                }
                maybe_cmd = rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break; };
                    if matches!(cmd, UiCommand::Shutdown) {
                        self.disconnect().await;
                        break;
                    }
                    self.dispatch_command(cmd).await;
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) async fn dispatch_command(&mut self, cmd: UiCommand) {
        match cmd {
            UiCommand::ToggleConnect => self.handle_toggle_connect().await,
            UiCommand::CancelConnect => {
                // Fast-path cancellation is already triggered from the UI callback directly.
                let _ = self.connect_cancel.request_cancel();
            }
            UiCommand::SelectNode(id) => self.handle_select_node(&id).await,
            UiCommand::SetNodesFilter(filter) => {
                self.nodes_filter = filter;
                self.sync_full_ui();
            }
            UiCommand::SetTrayFilter(filter) => {
                self.tray_filter = filter;
                self.sync_full_ui();
            }
            UiCommand::SetProxyMode(idx) => self.handle_set_proxy_mode(idx).await,
            UiCommand::SetCoreMode(idx) => self.handle_set_core_mode(idx).await,
            UiCommand::SetInboundMode(idx) => self.handle_set_inbound_mode(idx).await,
            UiCommand::SetTunDnsMode(idx) => self.handle_set_tun_dns_mode(idx).await,
            UiCommand::InstallService => self.handle_install_service().await,
            UiCommand::UninstallService => self.handle_uninstall_service().await,
            UiCommand::RefreshServiceStatus => self.handle_refresh_service_status().await,
            UiCommand::ScanNetworkTraces => self.handle_scan_network_traces().await,
            UiCommand::CleanNetworkTraces => self.handle_clean_network_traces().await,
            UiCommand::ImportInput(raw) => self.handle_import(&raw).await,
            UiCommand::PasteImport => self.handle_paste_import().await,
            UiCommand::RefreshSubscription => self.handle_refresh_subscription().await,
            UiCommand::RefreshSubById(id) => self.handle_refresh_sub_by_id(&id).await,
            UiCommand::ToggleSubCollapsed(id) => self.handle_toggle_sub_collapsed(&id),
            UiCommand::ProbeTcpAll => self.handle_probe_tcp_all(),
            UiCommand::ProbeUrlAll => self.handle_probe_url_all(),
            UiCommand::ProbeSubStart {
                gen_id,
                sub_id,
                total,
                label,
            } => self.handle_probe_sub_start(gen_id, sub_id, total, &label),
            UiCommand::ProbeTick {
                gen_id,
                sub_id,
                node_id,
                ms,
                done,
                total,
                label,
            } => self.handle_probe_tick(gen_id, sub_id, node_id, ms, done, total, &label),
            UiCommand::ProbeSubEnd { gen_id, sub_id } => self.handle_probe_sub_end(gen_id, sub_id),
            UiCommand::ProbeAllDone { gen_id, cancelled } => {
                self.handle_probe_all_done(gen_id, cancelled);
            }
            UiCommand::SpeedTick {
                gen_id,
                sub_id,
                node_id,
                speed,
                ping_ms,
                with_ping,
                done,
                total,
            } => self.handle_speed_tick(
                gen_id, sub_id, node_id, speed, ping_ms, with_ping, done, total,
            ),
            UiCommand::SpeedDone {
                gen_id,
                sub_id,
                cancelled,
            } => {
                self.handle_speed_done(gen_id, sub_id, cancelled);
            }
            UiCommand::ClearLogs
            | UiCommand::SetLogsSourceFilter(_)
            | UiCommand::CopyAllLogs
            | UiCommand::CopyConnectionText(_)
            | UiCommand::SaveDiagnostics => self.handle_activity_command(cmd).await,
            UiCommand::DismissError => self.set_error_banner(""),
            UiCommand::SetConnectionsFilter(filter) => {
                if let Ok(mut f) = self.connections_filter.lock() {
                    *f = filter;
                }
                push_connections_to_ui(
                    &self.ui,
                    &self.latest_connections,
                    &self.connections_filter,
                    &self.exe_icon_cache,
                );
            }
            UiCommand::CloseConnection(id) => self.handle_close_connection(&id).await,
            UiCommand::CloseAllConnections => self.handle_close_all_connections().await,
            UiCommand::OpenRoutingProfile(_)
            | UiCommand::ActivateRoutingProfile(_)
            | UiCommand::CreateRoutingProfile
            | UiCommand::ResetRoutingProfileGeo(_)
            | UiCommand::SaveRoutingProfile { .. }
            | UiCommand::DeleteRoutingProfile(_)
            | UiCommand::TogglePreset(_)
            | UiCommand::ToggleFinalAction
            | UiCommand::CreateEmptyRule(_)
            | UiCommand::SelectRule(_)
            | UiCommand::RenameRule { .. }
            | UiCommand::SetRuleAction { .. }
            | UiCommand::SetRulesFilter(_)
            | UiCommand::UpdateRuleEntryDraft { .. }
            | UiCommand::AddRuleEntries { .. }
            | UiCommand::AddQuickRuleEntry { .. }
            | UiCommand::RemoveRuleEntry { .. }
            | UiCommand::AddRule { .. }
            | UiCommand::ToggleRule(_)
            | UiCommand::MoveRule { .. }
            | UiCommand::DeleteRule(_) => self.handle_routing_command(cmd).await,
            UiCommand::RefreshProcesses(filter) => self.handle_refresh_processes(&filter).await,
            UiCommand::DownloadAsset(tag) => self.handle_download_asset(&tag).await,
            UiCommand::InstallRoutingPreset(id) => {
                self.handle_install_routing_preset(&id).await;
            }
            UiCommand::RefreshRawPreview => self.refresh_raw_preview_force(),
            UiCommand::ValidateRawPreview => self.handle_validate_raw_preview().await,
            UiCommand::CopyRawJson(which) => self.handle_copy_raw_json(which),
            UiCommand::ThemeModeChanged(idx) => self.handle_theme_mode_changed(idx),
            UiCommand::WindowMaterialChanged(idx) => self.handle_window_material_changed(idx),
            UiCommand::AccentChanged(idx) => self.handle_accent_changed(idx),
            UiCommand::CheckExitIp => self.handle_check_exit_ip(),
            UiCommand::ClearExitIp => self.handle_clear_exit_ip(),
            UiCommand::ExitIpDone(res) => self.handle_exit_ip_done(res),
            UiCommand::SetShowTrafficSparkline(v) => self.handle_set_show_traffic_sparkline(v),
            UiCommand::SetShowExitIpPill(v) => self.handle_set_show_exit_ip_pill(v),
            UiCommand::ToggleFavoriteNode { sub_id, node_id } => {
                self.handle_toggle_favorite_node(&sub_id, &node_id);
            }
            UiCommand::ToggleFavoritesCollapsed => self.handle_toggle_favorites_collapsed(),
            UiCommand::TestRoute(q) => self.handle_test_route(&q),
            UiCommand::QuickAddConnRule {
                kind,
                value,
                action,
            } => {
                self.handle_quick_add_conn_rule(&kind, &value, action).await;
            }
            UiCommand::RefreshCommandPalette(q) => self.handle_refresh_command_palette(&q),
            UiCommand::RunCommandPalette(id) => self.handle_run_command_palette(&id).await,
            UiCommand::SetHighRefreshRate(enabled) => self.handle_set_high_refresh_rate(enabled),
            UiCommand::WindowVisibility(visible) => self.handle_window_visibility(visible),
            UiCommand::SaveMixedPort(port) => self.handle_save_mixed_port(&port).await,
            UiCommand::SetMinimizeToTray(enabled) => self.handle_set_minimize_to_tray(enabled),
            UiCommand::SaveSubscriptionUa(ua) => self.handle_save_subscription_ua(&ua),
            UiCommand::SetSendHwid(_)
            | UiCommand::SetServerSortOrder(_)
            | UiCommand::SetSubAutoUpdate(_)
            | UiCommand::SetSubAutoPing(_)
            | UiCommand::SetSubInterval(_)
            | UiCommand::SaveSubTimeout(_)
            | UiCommand::SaveSubSettings { .. }
            | UiCommand::SavePingDefaults { .. }
            | UiCommand::ToggleSubPinned(_)
            | UiCommand::DeleteSubscription(_) => self.handle_subscription_command(cmd).await,
            UiCommand::ImportQrFile
            | UiCommand::ImportQrScreen
            | UiCommand::CopySubscriptionUrl(_)
            | UiCommand::ExportSubscriptionQr(_)
            | UiCommand::CloseQrModal
            | UiCommand::ProbeSubById(_)
            | UiCommand::ProbeNodeById(_)
            | UiCommand::ArchiveNode { .. }
            | UiCommand::CopyNodeAddress(_)
            | UiCommand::SpeedTestSubById(_)
            | UiCommand::OpenSubscriptionSettings(_) => {
                self.handle_qr_and_sub_action(cmd).await;
            }
            UiCommand::RenameSubscription { id, name } => {
                self.handle_rename_subscription(&id, &name);
            }
            UiCommand::SetFragmentEnabled(_)
            | UiCommand::SetFragmentPackets(_)
            | UiCommand::SaveFragmentParams { .. }
            | UiCommand::SetNoiseEnabled(_)
            | UiCommand::SetNoiseType(_)
            | UiCommand::SetNoiseApply(_)
            | UiCommand::SaveNoiseParams { .. } => {
                self.handle_obfuscation_command(cmd).await;
            }
            UiCommand::SetGlobalAutoEnabled(_)
            | UiCommand::SetSubAutoEnabled { .. }
            | UiCommand::AddAutoGroup { .. }
            | UiCommand::DeleteAutoGroup { .. }
            | UiCommand::SaveAutoGroup { .. }
            | UiCommand::LoadAutoGroupEditor { .. }
            | UiCommand::ToggleAutoGroupKey { .. }
            | UiCommand::SetAllAutoGroupKeys { .. }
            | UiCommand::LoadSubExclusions { .. }
            | UiCommand::ToggleSubExclusion { .. }
            | UiCommand::SetAllSubExclusions { .. } => {
                self.handle_auto_select_command(cmd).await;
            }
            UiCommand::SetAutostart(_)
            | UiCommand::SetStartMinimized(_)
            | UiCommand::SetAutoConnect(_)
            | UiCommand::SetDeepLinks(_)
            | UiCommand::SetKillSwitch(_)
            | UiCommand::SetGlobalHotkey(_)
            | UiCommand::SaveDnsConfig { .. }
            | UiCommand::RetestAutoGroup
            | UiCommand::OpenNodeEditor { .. }
            | UiCommand::SaveNodeEditor(_)
            | UiCommand::DuplicateNode { .. }
            | UiCommand::CloseNodeEditor
            | UiCommand::OpenSubEditor(_)
            | UiCommand::SaveSubEditor { .. }
            | UiCommand::CloseSubEditor
            | UiCommand::ExportBackup
            | UiCommand::ImportBackup
            | UiCommand::ExportSettingsOnly
            | UiCommand::ImportSettingsOnly
            | UiCommand::ResetSettingsKeepData
            | UiCommand::FactoryResetAll
            | UiCommand::CheckUpdates
            | UiCommand::OpenUpdateUrl
            | UiCommand::DeepLinkImport(_)
            | UiCommand::PowerResume
            | UiCommand::NetworkInterfaceChanged => {
                self.handle_extras_command(cmd).await;
            }
            UiCommand::CoreDroppedUnexpectedly => {
                self.handle_core_dropped_unexpectedly().await;
            }
            UiCommand::Shutdown => {}
        }
    }

    pub(super) fn all_nodes(&self) -> Vec<&Node> {
        self.subscriptions
            .iter()
            .flat_map(|s| s.nodes.iter())
            .collect()
    }

    pub(super) fn active_node(&self) -> Option<&Node> {
        let non_archived: Vec<&Node> = self
            .subscriptions
            .iter()
            .flat_map(|s| s.nodes.iter().filter(|n| !s.is_node_archived(n)))
            .collect();
        if let Some(target_id) = self.settings.active_node_id
            && let Some(found) = non_archived.iter().copied().find(|n| n.id == target_id)
        {
            return Some(found);
        }
        non_archived.into_iter().next()
    }

    pub(super) fn is_connected(&self) -> bool {
        self.using_service
            || self
                .runner
                .as_ref()
                .is_some_and(|r| r.state() == CoreState::Running)
    }

    pub(super) async fn handle_select_node(&mut self, id_str: &str) {
        if let Some(auto_sel) = parse_auto_id(id_str) {
            if self.active_auto == Some(auto_sel) {
                return;
            }
            self.active_auto = Some(auto_sel);
            let _ = self.ui.upgrade_in_event_loop(|win| {
                win.global::<AppData>().set_auto_now_label("".into());
            });
            self.sync_full_ui();
            self.refresh_raw_preview();
            self.reconnect_if_running().await;
            return;
        }
        let Ok(uuid) = Uuid::parse_str(id_str) else {
            return;
        };
        if self.active_auto.is_none() && self.settings.active_node_id == Some(uuid) {
            return;
        }
        self.active_auto = None;
        self.settings.active_node_id = Some(uuid);
        let _ = self.store.save_settings(&self.settings);
        self.sync_full_ui();
        self.refresh_raw_preview();
        self.reconnect_if_running().await;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PingStatus {
    Untested,
    TimedOut,
    Measured(u32),
}

impl From<Option<u32>> for PingStatus {
    fn from(value: Option<u32>) -> Self {
        match value {
            Some(ms) => Self::Measured(ms),
            None => Self::TimedOut,
        }
    }
}

impl PingStatus {
    fn display(self) -> (String, i32) {
        match self {
            Self::Untested => (String::new(), 0),
            Self::TimedOut => ("Timeout".to_owned(), 3),
            Self::Measured(ms) => {
                let tier = if ms < 120 {
                    1
                } else if ms < 300 {
                    2
                } else {
                    3
                };
                (format!("{ms} ms"), tier)
            }
        }
    }
}

fn push_connections_to_ui(
    ui: &Weak<AppWindow>,
    conns: &Arc<Mutex<Vec<ActiveConnection>>>,
    filter: &Arc<Mutex<String>>,
    icon_cache: &Arc<Mutex<HashMap<String, IconRgba>>>,
) {
    let needle = filter
        .lock()
        .map(|f| f.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let (items, app_rows) = if let Ok(guard) = conns.lock() {
        let conn_items = guard
            .iter()
            .filter(|c| {
                needle.is_empty()
                    || c.process.to_ascii_lowercase().contains(&needle)
                    || c.host.to_ascii_lowercase().contains(&needle)
                    || c.rule.to_ascii_lowercase().contains(&needle)
                    || c.outbound.to_ascii_lowercase().contains(&needle)
            })
            .take(200)
            .map(|c| ConnectionItem {
                id: SharedString::from(&c.id),
                process: SharedString::from(&c.process),
                destination: SharedString::from(if c.port.is_empty() {
                    c.host.clone()
                } else {
                    format!("{}:{}", c.host, c.port)
                }),
                network: SharedString::from(&c.network),
                rule: SharedString::from(&c.rule),
                outbound: SharedString::from(&c.outbound),
                traffic: SharedString::from(format!(
                    "↓{} ↑{}",
                    format_bytes(c.download_bytes),
                    format_bytes(c.upload_bytes)
                )),
            })
            .collect();
        let app_data = features::build_app_traffic_data(&guard, &needle);
        (conn_items, app_data)
    } else {
        (Vec::new(), Vec::new())
    };

    let icons: Vec<Option<IconRgba>> = if let Ok(cache) = icon_cache.lock() {
        app_rows
            .iter()
            .map(|(proc_name, ..)| {
                let lower = proc_name.to_ascii_lowercase();
                if lower == "unknown" || lower.is_empty() {
                    return None;
                }
                cache
                    .get(&lower)
                    .or_else(|| {
                        let suffix = format!("\\{lower}");
                        cache
                            .iter()
                            .find(|(k, _)| k.ends_with(&suffix))
                            .map(|(_, v)| v)
                    })
                    .cloned()
            })
            .collect()
    } else {
        vec![None; app_rows.len()]
    };

    let _ = ui.upgrade_in_event_loop(move |win| {
        let data = win.global::<AppData>();
        data.set_connections(ModelRc::new(VecModel::from(items)));
        data.set_app_traffic_items(ModelRc::new(VecModel::from(
            features::materialize_app_traffic_items(app_rows, icons),
        )));
    });
}

fn summarize_rule(r: &RoutingRule) -> String {
    let mut parts = Vec::new();
    if !r.domain_suffixes.is_empty() {
        parts.push(format!("suffix: {}", r.domain_suffixes.join(", ")));
    }
    if !r.domains.is_empty() {
        parts.push(format!("domain: {}", r.domains.join(", ")));
    }
    if !r.domain_keywords.is_empty() {
        parts.push(format!("keyword: {}", r.domain_keywords.join(", ")));
    }
    if !r.ip_cidrs.is_empty() {
        parts.push(format!("ip: {}", r.ip_cidrs.join(", ")));
    }
    if !r.process_names.is_empty() {
        parts.push(format!("process: {}", r.process_names.join(", ")));
    }
    if !r.rule_sets.is_empty() {
        parts.push(format!("rule_set: {}", r.rule_sets.join(", ")));
    }
    if !r.android_packages.is_empty() {
        parts.push(format!("android: {}", r.android_packages.join(", ")));
    }
    parts.join("  ·  ")
}

fn collect_filtered_log_text(logs: &Arc<Mutex<LogRingBuffer>>, source_filter: i32) -> String {
    let Ok(buf) = logs.lock() else {
        return String::new();
    };
    let mut lines = Vec::new();
    for entry in buf.iter() {
        let keep = match source_filter {
            1 => matches!(entry.source, LogSource::App),
            2 => matches!(entry.source, LogSource::SingBox),
            3 => matches!(entry.source, LogSource::Xray),
            _ => true,
        };
        if !keep {
            continue;
        }
        let tag = match entry.source {
            LogSource::App => "APP",
            LogSource::SingBox => "SB",
            LogSource::Xray => "XR",
        };
        lines.push(format!("[{tag}] {}", entry.message));
    }
    if lines.len() > 400 {
        lines.drain(..lines.len() - 400);
    }
    lines.join("\n")
}

fn push_logs_to_ui(ui: &Weak<AppWindow>, logs: &Arc<Mutex<LogRingBuffer>>) {
    let items: Vec<LogItem> = if let Ok(buf) = logs.lock() {
        buf.iter()
            .rev()
            .take(400)
            .map(|entry| {
                let tag = match entry.source {
                    LogSource::App => "APP",
                    LogSource::SingBox => "SB",
                    LogSource::Xray => "XR",
                };
                LogItem {
                    source: SharedString::from(tag),
                    text: SharedString::from(&entry.message),
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    let _ = ui.upgrade_in_event_loop(move |win| {
        let data = win.global::<AppData>();
        let filter = data.get_logs_source_filter();
        let mut lines: Vec<String> = items
            .iter()
            .rev()
            .filter(|e| match filter {
                1 => e.source.as_str() == "APP",
                2 => e.source.as_str() == "SB",
                3 => e.source.as_str() == "XR",
                _ => true,
            })
            .map(|e| format!("[{}] {}", e.source, e.text))
            .collect();
        if lines.len() > 400 {
            lines.drain(..lines.len() - 400);
        }
        data.set_logs_full_text(lines.join("\n").into());
        data.set_logs(ModelRc::new(VecModel::from(items)));
    });
}

fn make_log_notifier(
    ui: &Weak<AppWindow>,
    logs: &Arc<Mutex<LogRingBuffer>>,
    throttle: &Arc<Mutex<Instant>>,
    visible: &Arc<AtomicBool>,
) -> Arc<dyn Fn() + Send + Sync> {
    let ui = ui.clone();
    let logs = Arc::clone(logs);
    let throttle = Arc::clone(throttle);
    let visible = Arc::clone(visible);
    Arc::new(move || {
        if !visible.load(Ordering::Relaxed) {
            return;
        }
        let should_push = throttle.lock().is_ok_and(|mut last| {
            if last.elapsed() >= Duration::from_millis(120) {
                *last = Instant::now();
                true
            } else {
                false
            }
        });
        if should_push {
            push_logs_to_ui(&ui, &logs);
        }
    })
}

fn locate_runner(
    logs: &Arc<Mutex<LogRingBuffer>>,
    on_log: Arc<dyn Fn() + Send + Sync>,
    rules_dir: PathBuf,
) -> (Option<PathBuf>, Option<Arc<WinCoreRunner>>) {
    match find_cores_dir() {
        Ok(dir) => {
            if let Ok(mut buf) = logs.lock() {
                buf.push(
                    LogSource::App,
                    format!("Cores located at {}", dir.display()),
                );
            }
            let r = Arc::new(
                WinCoreRunner::new(dir.clone(), Arc::clone(logs), Some(on_log))
                    .with_xray_asset_dir(rules_dir),
            );
            (Some(dir), Some(r))
        }
        Err(err) => {
            if let Ok(mut buf) = logs.lock() {
                buf.push(LogSource::App, format!("Warning: {err}"));
            }
            (None, None)
        }
    }
}

fn resolve_geo_dat_paths(
    rules_dir: &std::path::Path,
    cores_dir: Option<&std::path::Path>,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let pick = |filename: &str| {
        let user_path = rules_dir.join(filename);
        if user_path.is_file() {
            return Some(user_path);
        }
        cores_dir.map(|c| c.join(filename)).filter(|p| p.is_file())
    };
    (pick("geosite.dat"), pick("geoip.dat"))
}

fn compile_active_plan(
    auto_members: Option<&[Node]>,
    single: Option<&Node>,
    core_mode: CoreMode,
    ctx: &BuildContext,
) -> Result<ExecutionPlan, twine_core::error::BuildError> {
    if let Some(members) = auto_members {
        let refs: Vec<&Node> = members.iter().collect();
        TandemPlanner::plan_auto_select(&refs, core_mode, ctx)
    } else if let Some(node) = single {
        TandemPlanner::plan(node, core_mode, ctx)
    } else {
        Err(twine_core::error::BuildError::InvalidConfig(
            "No server selected.".to_owned(),
        ))
    }
}

fn describe_plan(
    plan: &ExecutionPlan,
    ctx: &BuildContext,
) -> (String, u16, Option<ClashApiEndpoint>) {
    match plan {
        ExecutionPlan::SingBoxOnly { clash_api, .. } => (
            "sing-box".to_owned(),
            ctx.mixed_port,
            Some(clash_api.clone()),
        ),
        ExecutionPlan::Tandem { clash_api, .. } => (
            "Tandem: sing-box → Xray".to_owned(),
            ctx.mixed_port,
            Some(clash_api.clone()),
        ),
        ExecutionPlan::XrayOnly { .. } => ("Xray-core".to_owned(), ctx.xray_http_port, None),
    }
}

async fn resolve_target_ips(auto_members: Option<&[Node]>, single: Option<&Node>) -> Vec<IpAddr> {
    let mut host_ports: std::collections::BTreeMap<String, u16> = std::collections::BTreeMap::new();
    if let Some(members) = auto_members {
        for n in members {
            let h = n.server.trim();
            if !h.is_empty() {
                host_ports.entry(h.to_owned()).or_insert(n.port);
            }
        }
    } else if let Some(node) = single {
        let h = node.server.trim();
        if !h.is_empty() {
            host_ports.insert(h.to_owned(), node.port);
        }
    }
    if host_ports.is_empty() {
        return Vec::new();
    }

    // Resolve all unique server hostnames concurrently under a single overall 3s budget.
    let mut set = tokio::task::JoinSet::new();
    for (host, port) in host_ports {
        set.spawn(async move { resolve_server_ips(&host, port).await });
    }
    let mut all_ips = std::collections::BTreeSet::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(res) = set.join_next().await {
            if let Ok(ips) = res {
                all_ips.extend(ips);
            }
        }
    })
    .await;
    all_ips.into_iter().collect()
}

async fn resolve_server_ips(server: &str, port: u16) -> Vec<IpAddr> {
    let bare = server.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return vec![ip];
    }
    let lookup = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((bare, port)),
    )
    .await;
    let Ok(Ok(addrs)) = lookup else {
        return Vec::new();
    };
    addrs.map(|sa| sa.ip()).collect()
}

async fn drain_service_logs_loop(
    mut shutdown: watch::Receiver<bool>,
    ui: Weak<AppWindow>,
    logs: Arc<Mutex<LogRingBuffer>>,
    visible: Arc<AtomicBool>,
) {
    let mut last_seq = 0u64;
    let mut last_instance_id = 0u64;
    let mut backoff_secs = 1u64;
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {
                let seq = last_seq;
                let res = tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::task::spawn_blocking(move || ServiceIpcClient::drain_logs(seq)),
                )
                .await;
                match res {
                    Ok(Ok(Ok((instance_id, entries)))) => {
                        backoff_secs = 1;
                        if instance_id != 0 && last_instance_id != 0 && instance_id != last_instance_id {
                            last_seq = 0;
                        }
                        if instance_id != 0 {
                            last_instance_id = instance_id;
                        }
                        if !entries.is_empty() {
                            if let Ok(mut buf) = logs.lock() {
                                for entry in entries {
                                    last_seq = last_seq.max(entry.seq);
                                    let src = match entry.source.as_str() {
                                        "singbox" => LogSource::SingBox,
                                        "xray" => LogSource::Xray,
                                        _ => LogSource::App,
                                    };
                                    buf.push(src, entry.message);
                                }
                            }
                            if visible.load(Ordering::Relaxed) {
                                push_logs_to_ui(&ui, &logs);
                            }
                        }
                    }
                    _ => {
                        backoff_secs = (backoff_secs * 2).min(8);
                    }
                }
            }
        }
    }
}

fn build_slint_sub_groups(groups: Vec<SubGroupData>) -> Vec<SubGroup> {
    groups
        .into_iter()
        .map(|g| {
            let notices: Vec<NoticeItem> = g
                .notices
                .into_iter()
                .map(|text| {
                    let ratio = parse_notice_ratio(&text);
                    NoticeItem {
                        text: SharedString::from(text),
                        has_bar: ratio.is_some(),
                        ratio: ratio.unwrap_or(0.0),
                    }
                })
                .collect();
            let nodes = build_slint_node_items(g.nodes);
            SubGroup {
                id: SharedString::from(g.id),
                title: SharedString::from(g.title),
                meta_line: SharedString::from(g.meta_line),
                quota: SharedString::from(g.quota),
                quota_ratio: g.quota_ratio,
                quota_unlimited: g.quota_unlimited,
                expire: SharedString::from(g.expire),
                has_remote: g.source == SubSource::Remote,
                refreshing: g.activity == SubActivity::Refreshing,
                probing: g.activity == SubActivity::Probing,
                collapsed: g.collapsed,
                pinned: g.pinned,
                speed_testing: g.activity == SubActivity::SpeedTesting,
                activity_progress: g.activity_progress,
                auto_rows: ModelRc::new(VecModel::from(build_slint_auto_rows(g.auto_buttons))),
                notices: ModelRc::new(VecModel::from(notices)),
                nodes: ModelRc::new(VecModel::from(nodes)),
            }
        })
        .collect()
}

/// Extracts a `0.0..=1.0` ratio from provider traffic notices like `"Остаток трафика LTE: 61.7/80GB"`.
fn parse_notice_ratio(text: &str) -> Option<f32> {
    let lower = text.to_lowercase();
    let slash_idx = lower.find('/')?;
    let before = lower[..slash_idx].trim_end();
    let after = lower[slash_idx + 1..].trim_start();

    let num_end = after
        .bytes()
        .take_while(|b| b.is_ascii_digit() || *b == b'.' || *b == b',')
        .count();
    if num_end == 0 {
        return None;
    }
    let unit = after[num_end..].trim_start();
    if !(unit.starts_with("gb")
        || unit.starts_with("mb")
        || unit.starts_with("tb")
        || unit.starts_with("kb")
        || unit.starts_with("гб")
        || unit.starts_with("мб")
        || unit.starts_with("тб"))
    {
        return None;
    }
    let total: f32 = after[..num_end].replace(',', ".").parse().ok()?;
    if total <= 0.0 {
        return None;
    }

    let left_rev: String = before
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == ',')
        .collect();
    if left_rev.is_empty() {
        return None;
    }
    let left_str: String = left_rev.chars().rev().collect();
    let current: f32 = left_str.replace(',', ".").parse().ok()?;
    Some((current / total).clamp(0.0, 1.0))
}

#[allow(clippy::cast_precision_loss)]
fn format_sub_userinfo(sub: &Subscription) -> (String, f32, bool, String) {
    sub.meta.userinfo.map_or_else(
        || (String::new(), 0.0_f32, false, String::new()),
        |u| {
            let unlimited = u.total_bytes == 0;
            let q = if unlimited {
                format!("{} / ∞", format_bytes(u.used_bytes()))
            } else {
                format!(
                    "{} / {}",
                    format_bytes(u.used_bytes()),
                    format_bytes(u.total_bytes)
                )
            };
            let ratio = if unlimited {
                1.0
            } else {
                (u.used_bytes() as f32 / u.total_bytes as f32).clamp(0.0, 1.0)
            };
            let exp = u
                .expire_unix
                .map(|ts| format!("Exp: {}", format_unix_date(ts)))
                .unwrap_or_default();
            (q, ratio, unlimited, exp)
        },
    )
}

/// Formats concise Happ-style node metadata (`VLESS / TCP / REALITY`).
fn format_happ_badge(node: &Node) -> String {
    use twine_core::model::{Protocol, Security, Transport};
    let proto = match &node.protocol {
        Protocol::Vless { .. } => "VLESS",
        Protocol::Vmess { .. } => "VMESS",
        Protocol::Trojan { .. } => "TROJAN",
        Protocol::Shadowsocks { .. } => "SS",
        Protocol::Hysteria2 { .. } => "HY2",
        Protocol::Tuic { .. } => "TUIC",
        Protocol::WireGuard { .. } => "WireGuard",
    };
    let transport = match (&node.protocol, &node.transport) {
        (Protocol::Hysteria2 { .. } | Protocol::Tuic { .. }, _) => "QUIC",
        (_, Transport::Tcp { .. }) => "TCP",
        (_, Transport::Ws { .. }) => "WS",
        (_, Transport::Grpc { .. }) => "GRPC",
        (_, Transport::HttpUpgrade { .. }) => "HTTPUP",
        (_, Transport::Xhttp { .. }) => "XHTTP",
        (_, Transport::Mkcp { .. }) => "MKCP",
    };
    let security = match &node.security {
        Security::None => None,
        Security::Tls(_) => Some("TLS"),
        Security::Reality(_) => Some("REALITY"),
    };
    match security {
        Some(sec) => format!("{proto} / {transport} / {sec}"),
        None => format!("{proto} / {transport}"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoSelectTarget {
    Global(Uuid),
    Subscription(Uuid, Uuid),
}

fn format_auto_id_global(group_id: Uuid) -> String {
    format!("auto:global:{group_id}")
}

fn format_auto_id_sub(sub_id: Uuid, group_id: Uuid) -> String {
    format!("auto:{sub_id}:{group_id}")
}

fn parse_auto_id(id: &str) -> Option<AutoSelectTarget> {
    let rest = id.strip_prefix("auto:")?;
    let (scope, group_str) = rest.rsplit_once(':')?;
    let group_id = Uuid::parse_str(group_str).ok()?;
    if scope == "global" {
        return Some(AutoSelectTarget::Global(group_id));
    }
    let sub_id = Uuid::parse_str(scope).ok()?;
    Some(AutoSelectTarget::Subscription(sub_id, group_id))
}

fn sub_group_members<'a>(sub: &'a Subscription, group: &AutoSelectGroup) -> Vec<&'a Node> {
    sub.nodes
        .iter()
        .filter(|n| !sub.is_node_archived(n) && group.includes_node(n, &node_exclusion_key(n)))
        .collect()
}

fn sub_test_exclusion_list(sub: &Subscription, scope: i32) -> &[String] {
    match scope {
        1 => &sub.speed_excluded,
        2 => &sub.archived_nodes,
        _ => &sub.ping_excluded,
    }
}

fn sub_test_exclusion_list_mut(sub: &mut Subscription, scope: i32) -> &mut Vec<String> {
    match scope {
        1 => &mut sub.speed_excluded,
        2 => &mut sub.archived_nodes,
        _ => &mut sub.ping_excluded,
    }
}

fn to_auto_select_row_item(group: &AutoSelectGroup, member_count: usize) -> AutoSelectRowItem {
    AutoSelectRowItem {
        id: SharedString::from(group.id.to_string()),
        name: SharedString::from(&group.name),
        icon_idx: group.icon.to_index(),
        enabled: group.enabled,
        mode_idx: group.mode.to_index(),
        keywords: SharedString::from(group.format_keywords()),
        summary: SharedString::from(group.summary_label()),
        member_count: i32::try_from(member_count).unwrap_or(0),
        key_count: i32::try_from(group.keys.len()).unwrap_or(0),
    }
}

struct AutoBtnData {
    id: String,
    group_id: String,
    label: String,
    meta: String,
    icon_idx: i32,
    selected: bool,
}

fn empty_auto_btn_item() -> AutoSelectBtnItem {
    AutoSelectBtnItem {
        id: SharedString::new(),
        group_id: SharedString::new(),
        label: SharedString::new(),
        meta: SharedString::new(),
        icon_idx: 0,
        selected: false,
    }
}

fn to_slint_auto_btn(b: AutoBtnData) -> AutoSelectBtnItem {
    AutoSelectBtnItem {
        id: SharedString::from(b.id),
        group_id: SharedString::from(b.group_id),
        label: SharedString::from(b.label),
        meta: SharedString::from(b.meta),
        icon_idx: b.icon_idx,
        selected: b.selected,
    }
}

fn build_slint_auto_rows(buttons: Vec<AutoBtnData>) -> Vec<AutoSelectBtnRow> {
    let mut rows = Vec::new();
    let mut iter = buttons.into_iter();
    while let Some(left) = iter.next() {
        let right = iter.next();
        rows.push(AutoSelectBtnRow {
            left: to_slint_auto_btn(left),
            has_right: right.is_some(),
            right: right.map_or_else(empty_auto_btn_item, to_slint_auto_btn),
        });
    }
    rows
}

fn toggle_key_in_vec(list: &mut Vec<String>, key: &str) {
    if let Some(pos) = list.iter().position(|k| k == key) {
        list.remove(pos);
    } else {
        list.push(key.to_owned());
    }
}

fn apply_bulk_exclusions(list: &mut Vec<String>, keys: &[String], add: bool) {
    if add {
        for key in keys {
            if !list.iter().any(|existing| existing == key) {
                list.push(key.clone());
            }
        }
    } else {
        list.retain(|existing| !keys.iter().any(|k| k == existing));
    }
}

struct PoolRowData {
    key: String,
    name: String,
    subtitle: String,
    country_code: String,
    listed: bool,
    keyword_matched: bool,
    effective_included: bool,
}

fn build_slint_pool_items(rows: Vec<PoolRowData>) -> Vec<PoolServerItem> {
    rows.into_iter()
        .map(|r| PoolServerItem {
            key: SharedString::from(r.key),
            name: SharedString::from(r.name),
            subtitle: SharedString::from(r.subtitle),
            flag: render_country_flag(&r.country_code),
            listed: r.listed,
            keyword_matched: r.keyword_matched,
            effective_included: r.effective_included,
        })
        .collect()
}

struct ExclusionRowData {
    key: String,
    name: String,
    subtitle: String,
    country_code: String,
    excluded: bool,
}

fn build_slint_exclusion_items(rows: Vec<ExclusionRowData>) -> Vec<ExclusionNodeItem> {
    rows.into_iter()
        .map(|r| ExclusionNodeItem {
            key: SharedString::from(r.key),
            name: SharedString::from(r.name),
            subtitle: SharedString::from(r.subtitle),
            flag: render_country_flag(&r.country_code),
            excluded: r.excluded,
        })
        .collect()
}

fn preserve_subscription_ids(existing: &Subscription, refreshed: &mut Subscription) {
    refreshed.id = existing.id;
    refreshed.custom_name.clone_from(&existing.custom_name);
    let mut old_ids: HashMap<(&str, &str, u16), Uuid> = existing
        .nodes
        .iter()
        .map(|n| ((n.name.as_str(), n.server.as_str(), n.port), n.id))
        .collect();
    for node in &mut refreshed.nodes {
        let key = (node.name.as_str(), node.server.as_str(), node.port);
        if let Some(old_id) = old_ids.remove(&key) {
            node.id = old_id;
        }
    }
}

struct SubGroupData {
    id: String,
    title: String,
    meta_line: String,
    quota: String,
    quota_ratio: f32,
    quota_unlimited: bool,
    expire: String,
    source: SubSource,
    activity: SubActivity,
    activity_progress: f32,
    auto_buttons: Vec<AutoBtnData>,
    collapsed: bool,
    pinned: bool,
    notices: Vec<String>,
    nodes: Vec<NodeRowData>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubActivity {
    Idle,
    Refreshing,
    Probing,
    SpeedTesting,
}

fn format_sub_meta_line(
    sub: &Subscription,
    activity: SubActivity,
    progress: Option<(usize, usize)>,
) -> String {
    match activity {
        SubActivity::Refreshing => "Updating...".to_owned(),
        SubActivity::Probing => match progress {
            Some((done, tot)) if tot > 0 => format!("Pinging · {done} / {tot}"),
            _ => "Pinging servers...".to_owned(),
        },
        SubActivity::SpeedTesting => match progress {
            Some((done, tot)) if tot > 0 => format!("Testing speed · {done} / {tot}"),
            _ => "Testing speed...".to_owned(),
        },
        SubActivity::Idle => {
            let mut parts = Vec::new();
            if let Some(ts) = sub.updated_at_unix {
                parts.push(format_unix_date(ts));
            }
            parts.push(format!(
                "{} server{}",
                sub.nodes.len(),
                if sub.nodes.len() == 1 { "" } else { "s" }
            ));
            if let Some(h) = sub.meta.update_interval_hours {
                parts.push(format!("Auto {h}h"));
            }
            parts.join(" · ")
        }
    }
}

fn build_slint_rule_entries(entries: Vec<PreparedEntry>) -> Vec<RuleEntryItem> {
    entries
        .into_iter()
        .map(|p| {
            let (icon, has_icon) = rgba_to_slint_image(p.icon);
            RuleEntryItem {
                kind: SharedString::from(p.data.kind),
                value: SharedString::from(p.data.value),
                icon,
                has_icon,
                is_path: p.data.is_path,
            }
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SubSource {
    Local,
    Remote,
}

fn sync_nodes_model_in_place(
    existing: &ModelRc<NodeItem>,
    next: Vec<NodeItem>,
    replace: impl FnOnce(ModelRc<NodeItem>),
) {
    if let Some(vec_model) = existing.as_any().downcast_ref::<VecModel<NodeItem>>()
        && vec_model.row_count() == next.len()
    {
        for (idx, item) in next.into_iter().enumerate() {
            let changed = vec_model
                .row_data(idx)
                .is_none_or(|prev| !node_item_eq(&prev, &item));
            if changed {
                vec_model.set_row_data(idx, item);
            }
        }
        return;
    }
    replace(ModelRc::new(VecModel::from(next)));
}

fn node_item_eq(a: &NodeItem, b: &NodeItem) -> bool {
    a.id == b.id
        && a.sub_id == b.sub_id
        && a.name == b.name
        && a.country_code == b.country_code
        && a.server == b.server
        && a.badge == b.badge
        && a.is_tandem == b.is_tandem
        && a.selected == b.selected
        && a.favorite == b.favorite
        && a.ping_text == b.ping_text
        && a.ping_tier == b.ping_tier
        && a.has_speed == b.has_speed
        && a.speed_text == b.speed_text
}

fn sync_sub_groups_in_place(
    existing: &ModelRc<SubGroup>,
    next: Vec<SubGroup>,
    replace: impl FnOnce(ModelRc<SubGroup>),
) {
    if let Some(vec_model) = existing.as_any().downcast_ref::<VecModel<SubGroup>>()
        && vec_model.row_count() == next.len()
    {
        let same_ids = next
            .iter()
            .enumerate()
            .all(|(idx, g)| vec_model.row_data(idx).is_some_and(|p| p.id == g.id));
        if same_ids {
            for (idx, mut item) in next.into_iter().enumerate() {
                let Some(prev) = vec_model.row_data(idx) else {
                    vec_model.set_row_data(idx, item);
                    continue;
                };
                // Reuse the inner VecModel<NodeItem> so Slint never tears down scrolling server rows.
                let nodes_same_len = prev
                    .nodes
                    .as_any()
                    .downcast_ref::<VecModel<NodeItem>>()
                    .zip(item.nodes.as_any().downcast_ref::<VecModel<NodeItem>>())
                    .is_some_and(|(pm, nm)| pm.row_count() == nm.row_count());
                if nodes_same_len
                    && let (Some(pm), Some(nm)) = (
                        prev.nodes.as_any().downcast_ref::<VecModel<NodeItem>>(),
                        item.nodes.as_any().downcast_ref::<VecModel<NodeItem>>(),
                    )
                {
                    for ni in 0..nm.row_count() {
                        if let Some(n_item) = nm.row_data(ni) {
                            let n_changed = pm
                                .row_data(ni)
                                .is_none_or(|p_item| !node_item_eq(&p_item, &n_item));
                            if n_changed {
                                pm.set_row_data(ni, n_item);
                            }
                        }
                    }
                    item.nodes = prev.nodes.clone();
                }
                let header_changed = prev.title != item.title
                    || prev.meta_line != item.meta_line
                    || prev.quota != item.quota
                    || (prev.quota_ratio - item.quota_ratio).abs() > f32::EPSILON
                    || prev.quota_unlimited != item.quota_unlimited
                    || prev.expire != item.expire
                    || prev.has_remote != item.has_remote
                    || prev.refreshing != item.refreshing
                    || prev.probing != item.probing
                    || prev.collapsed != item.collapsed
                    || prev.pinned != item.pinned
                    || prev.speed_testing != item.speed_testing
                    || (prev.activity_progress - item.activity_progress).abs() > f32::EPSILON
                    || !auto_rows_eq(&prev.auto_rows, &item.auto_rows)
                    || !notices_eq(&prev.notices, &item.notices)
                    || !nodes_same_len;
                if header_changed {
                    vec_model.set_row_data(idx, item);
                }
            }
            return;
        }
    }
    replace(ModelRc::new(VecModel::from(next)));
}

fn auto_btn_eq(a: &AutoSelectBtnItem, b: &AutoSelectBtnItem) -> bool {
    a.id == b.id
        && a.group_id == b.group_id
        && a.label == b.label
        && a.meta == b.meta
        && a.icon_idx == b.icon_idx
        && a.selected == b.selected
}

fn auto_rows_eq(a: &ModelRc<AutoSelectBtnRow>, b: &ModelRc<AutoSelectBtnRow>) -> bool {
    if a.row_count() != b.row_count() {
        return false;
    }
    (0..a.row_count()).all(|i| match (a.row_data(i), b.row_data(i)) {
        (Some(ra), Some(rb)) => {
            auto_btn_eq(&ra.left, &rb.left)
                && ra.has_right == rb.has_right
                && (!ra.has_right || auto_btn_eq(&ra.right, &rb.right))
        }
        (None, None) => true,
        _ => false,
    })
}

fn notices_eq(a: &ModelRc<NoticeItem>, b: &ModelRc<NoticeItem>) -> bool {
    if a.row_count() != b.row_count() {
        return false;
    }
    (0..a.row_count()).all(|i| match (a.row_data(i), b.row_data(i)) {
        (Some(na), Some(nb)) => {
            na.text == nb.text
                && na.has_bar == nb.has_bar
                && (na.ratio - nb.ratio).abs() <= f32::EPSILON
        }
        (None, None) => true,
        _ => false,
    })
}

fn build_slint_node_items(node_items: Vec<NodeRowData>) -> Vec<NodeItem> {
    node_items
        .into_iter()
        .map(|n| NodeItem {
            id: SharedString::from(n.id),
            sub_id: SharedString::from(n.sub_id),
            name: SharedString::from(n.name),
            flag: render_country_flag(&n.country_code),
            country_code: SharedString::from(n.country_code),
            server: SharedString::from(n.server),
            badge: SharedString::from(n.badge),
            is_tandem: n.is_tandem,
            selected: n.selected,
            favorite: n.favorite,
            ping_text: SharedString::from(n.ping_text),
            ping_tier: n.ping_tier,
            has_speed: !n.speed_text.is_empty(),
            speed_text: SharedString::from(n.speed_text),
        })
        .collect()
}

struct NodeRowData {
    id: String,
    sub_id: String,
    name: String,
    country_code: String,
    server: String,
    badge: String,
    is_tandem: bool,
    selected: bool,
    favorite: bool,
    ping_text: String,
    ping_tier: i32,
    speed_text: String,
}

#[derive(Default)]
struct SubSummary {
    has_remote: bool,
    title: String,
    meta_line: String,
    quota: String,
    quota_ratio: f32,
    expire: String,
    announce: String,
    notices: Vec<SharedString>,
}

fn format_duration(duration: Duration) -> String {
    let total = duration.as_secs();
    let h = total / 3600;
    let m = (total % 3600) / 60;
    let s = total % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

/// Converts a Unix timestamp (seconds) to `DD.MM.YYYY` without extra chrono dependency.
fn format_unix_date(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{d:02}.{m:02}.{year:04}")
}

fn format_speed(bytes_per_sec: u64) -> String {
    format!("{}/s", format_bytes(bytes_per_sec))
}

fn normalize_https_url(
    label: &str,
    raw: &str,
    default_url: &str,
) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Some(default_url.to_owned()));
    }
    if !trimmed.starts_with("https://") {
        return Err(format!("{label} URL must start with https://"));
    }
    Ok(Some(trimmed.to_owned()))
}

fn parse_profile_geo_sources(
    form: &RoutingProfileForm,
    existing: Option<&GeoSources>,
) -> Result<GeoSources, String> {
    Ok(GeoSources {
        adblock_srs_url: existing
            .and_then(|g| g.adblock_srs_url.clone())
            .or_else(|| Some(DEFAULT_ADBLOCK_SRS_URL.to_owned())),
        geosite_ru_srs_url: normalize_https_url(
            "geosite.srs",
            &form.geosite_srs_url,
            DEFAULT_GEOSITE_RU_SRS_URL,
        )?,
        geoip_ru_srs_url: normalize_https_url(
            "geoip.srs",
            &form.geoip_srs_url,
            DEFAULT_GEOIP_RU_SRS_URL,
        )?,
        geosite_private_srs_url: existing
            .and_then(|g| g.geosite_private_srs_url.clone())
            .or_else(|| Some(DEFAULT_GEOSITE_PRIVATE_SRS_URL.to_owned())),
        geosite_dat_url: normalize_https_url(
            "geosite.dat",
            &form.geosite_dat_url,
            DEFAULT_GEOSITE_DAT_URL,
        )?,
        geoip_dat_url: normalize_https_url(
            "geoip.dat",
            &form.geoip_dat_url,
            DEFAULT_GEOIP_DAT_URL,
        )?,
    })
}

fn build_rule_editor_state(
    profile: &RoutingProfile,
    selected_rule_id: Option<Uuid>,
    filter: &str,
) -> (Vec<RuleItem>, String, String, i32, Vec<RuleEntryData>) {
    let selected_id = selected_rule_id
        .filter(|id| profile.rules.iter().any(|r| r.id == *id))
        .or_else(|| profile.rules.first().map(|r| r.id));

    let needle = filter.trim().to_ascii_lowercase();
    let rule_items: Vec<RuleItem> = profile
        .rules
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            needle.is_empty()
                || r.name.to_ascii_lowercase().contains(&needle)
                || summarize_rule(r).to_ascii_lowercase().contains(&needle)
        })
        .map(|(idx, r)| RuleItem {
            id: SharedString::from(r.id.to_string()),
            priority: i32::try_from(idx + 1).unwrap_or(i32::MAX),
            name: SharedString::from(&r.name),
            action: SharedString::from(match r.action {
                RuleAction::Proxy => "PROXY",
                RuleAction::Direct => "DIRECT",
                RuleAction::Block => "BLOCK",
            }),
            summary: SharedString::from(summarize_rule(r)),
            entry_count: count_entries(r),
            enabled: r.enabled,
            selected: selected_id == Some(r.id),
        })
        .collect();

    let (sel_id_str, sel_name, sel_action, sel_entries) = selected_id
        .and_then(|id| profile.rules.iter().find(|r| r.id == id))
        .map_or_else(
            || (String::new(), String::new(), 0_i32, Vec::new()),
            |r| {
                let act = match r.action {
                    RuleAction::Proxy => 0,
                    RuleAction::Direct => 1,
                    RuleAction::Block => 2,
                };
                (r.id.to_string(), r.name.clone(), act, collect_entries(r))
            },
        );

    (rule_items, sel_id_str, sel_name, sel_action, sel_entries)
}

#[allow(clippy::cast_precision_loss)]
fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn is_valid_range(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    match trimmed.split_once('-') {
        Some((lo, hi)) => {
            if let (Ok(a), Ok(b)) = (lo.parse::<u32>(), hi.parse::<u32>()) {
                a <= b
            } else {
                false
            }
        }
        None => trimmed.parse::<u32>().is_ok(),
    }
}

const fn global_interval_from_idx(idx: i32) -> u32 {
    match idx {
        1 => 1,
        2 => 3,
        3 => 6,
        4 => 12,
        5 => 24,
        _ => 0,
    }
}

const fn global_interval_to_idx(hours: u32) -> i32 {
    match hours {
        1 => 1,
        3 => 2,
        6 => 3,
        12 => 4,
        24 => 5,
        _ => 0,
    }
}

fn apply_notice_slot(win: &AppWindow, slot: usize, msg: &str) {
    let data = win.global::<AppData>();
    match slot {
        0 => data.set_settings_saved_notice(msg.into()),
        1 => data.set_routing_saved_notice(msg.into()),
        2 => data.set_sub_notice(msg.into()),
        3 => data.set_diag_status(msg.into()),
        4 => data.set_raw_copy_status(msg.into()),
        _ => {}
    }
}

type IconRgba = (u32, u32, Vec<u8>);

fn build_sub_auto_group_rows(sub: &Subscription) -> Vec<AutoSelectRowItem> {
    sub.auto_groups
        .iter()
        .map(|grp| {
            let count = sub_group_members(sub, grp).len();
            to_auto_select_row_item(grp, count)
        })
        .collect()
}

fn load_and_migrate_state(store: &JsonFileStore) -> (AppSettings, Vec<Subscription>) {
    let mut settings = store.load_settings().unwrap_or_default();
    let mut subscriptions = store.load_subscriptions().unwrap_or_default();
    migrate_legacy_info_nodes(&mut subscriptions);
    let any_lte = subscriptions
        .iter()
        .any(|s| s.nodes.iter().any(is_lte_node));
    if settings.global_auto_select.migrate_legacy(any_lte) {
        let _ = store.save_settings(&settings);
    }
    let mut subs_migrated = false;
    for sub in &mut subscriptions {
        if sub.migrate_legacy_auto_groups() {
            subs_migrated = true;
        }
    }
    if subs_migrated {
        let _ = store.save_subscriptions(&subscriptions);
    }
    (settings, subscriptions)
}

fn migrate_legacy_info_nodes(subscriptions: &mut [Subscription]) {
    for sub in subscriptions {
        let raw = std::mem::take(&mut sub.nodes);
        let (real, notices) = split_info_nodes(raw);
        sub.nodes = real;
        for notice in notices {
            if !sub.meta.info_notices.contains(&notice) {
                sub.meta.info_notices.push(notice);
            }
        }
    }
}

struct EffectivePingConfig {
    ping_type: PingType,
    proxy_mode: ProxyPingMode,
    ping_url: String,
    concurrency: usize,
}

struct PreparedEntry {
    data: RuleEntryData,
    icon: Option<IconRgba>,
}

struct PreparedSuggestion {
    data: RuleSuggestionData,
    icon: Option<IconRgba>,
}

fn rgba_to_slint_image(rgba: Option<IconRgba>) -> (Image, bool) {
    let Some((width, height, bytes)) = rgba else {
        return (Image::default(), false);
    };
    let expected = (width as usize)
        .saturating_mul(height as usize)
        .saturating_mul(4);
    if width == 0 || height == 0 || bytes.len() != expected {
        return (Image::default(), false);
    }
    let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&bytes, width, height);
    (Image::from_rgba8(buf), true)
}

fn format_speed_result(speed: SpeedResult) -> String {
    match (speed.download_mbps, speed.upload_mbps) {
        (Some(dl), Some(ul)) => format!("↓ {}  ↑ {}", format_speed_mbps(dl), format_speed_mbps(ul)),
        (Some(dl), None) => format!("↓ {}", format_speed_mbps(dl)),
        (None, Some(ul)) => format!("↑ {}", format_speed_mbps(ul)),
        (None, None) => String::new(),
    }
}

fn format_speed_mbps(mbps: f32) -> String {
    if mbps < 10.0 {
        format!("{mbps:.1} Mbps")
    } else {
        format!("{mbps:.0} Mbps")
    }
}

const fn ping_type_from_idx(idx: i32) -> PingType {
    match idx {
        1 => PingType::ViaProxyHead,
        2 => PingType::Tcp,
        3 => PingType::Icmp,
        _ => PingType::ViaProxyGet,
    }
}

const fn ping_type_to_idx(pt: PingType) -> i32 {
    match pt {
        PingType::ViaProxyGet => 0,
        PingType::ViaProxyHead => 1,
        PingType::Tcp => 2,
        PingType::Icmp => 3,
    }
}

const fn opt_ping_type_from_idx(idx: i32) -> Option<PingType> {
    match idx {
        1 => Some(PingType::ViaProxyGet),
        2 => Some(PingType::ViaProxyHead),
        3 => Some(PingType::Tcp),
        4 => Some(PingType::Icmp),
        _ => None,
    }
}

const fn opt_ping_type_to_idx(pt: Option<PingType>) -> i32 {
    match pt {
        Some(PingType::ViaProxyGet) => 1,
        Some(PingType::ViaProxyHead) => 2,
        Some(PingType::Tcp) => 3,
        Some(PingType::Icmp) => 4,
        None => 0,
    }
}

const fn ping_mode_from_idx(idx: i32) -> ProxyPingMode {
    if idx == 1 {
        ProxyPingMode::Double
    } else {
        ProxyPingMode::KeepAlive
    }
}

const fn ping_mode_to_idx(mode: ProxyPingMode) -> i32 {
    match mode {
        ProxyPingMode::KeepAlive => 0,
        ProxyPingMode::Double => 1,
    }
}

const fn opt_ping_mode_from_idx(idx: i32) -> Option<ProxyPingMode> {
    match idx {
        1 => Some(ProxyPingMode::KeepAlive),
        2 => Some(ProxyPingMode::Double),
        _ => None,
    }
}

const fn opt_ping_mode_to_idx(mode: Option<ProxyPingMode>) -> i32 {
    match mode {
        Some(ProxyPingMode::KeepAlive) => 1,
        Some(ProxyPingMode::Double) => 2,
        None => 0,
    }
}

const fn speed_provider_from_idx(idx: i32) -> SpeedTestProvider {
    match idx {
        1 => SpeedTestProvider::Cloudflare10Mb,
        2 => SpeedTestProvider::CacheFly10Mb,
        3 => SpeedTestProvider::Ookla,
        _ => SpeedTestProvider::Cloudflare5Mb,
    }
}

const fn speed_provider_to_idx(provider: SpeedTestProvider) -> i32 {
    match provider {
        SpeedTestProvider::Cloudflare5Mb => 0,
        SpeedTestProvider::Cloudflare10Mb => 1,
        SpeedTestProvider::CacheFly10Mb => 2,
        SpeedTestProvider::Ookla => 3,
    }
}

const fn opt_speed_provider_from_idx(idx: i32) -> Option<SpeedTestProvider> {
    match idx {
        1 => Some(SpeedTestProvider::Cloudflare5Mb),
        2 => Some(SpeedTestProvider::Cloudflare10Mb),
        3 => Some(SpeedTestProvider::CacheFly10Mb),
        4 => Some(SpeedTestProvider::Ookla),
        _ => None,
    }
}

const fn opt_speed_provider_to_idx(provider: Option<SpeedTestProvider>) -> i32 {
    match provider {
        Some(SpeedTestProvider::Cloudflare5Mb) => 1,
        Some(SpeedTestProvider::Cloudflare10Mb) => 2,
        Some(SpeedTestProvider::CacheFly10Mb) => 3,
        Some(SpeedTestProvider::Ookla) => 4,
        None => 0,
    }
}
