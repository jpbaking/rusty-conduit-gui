// Result type of every command registered in `ipc_handler!` (`src-tauri/src/commands.rs`).
// The keys must match that list exactly: `cargo test -p rusty-conduit-gui ipc_command_map` checks it.
import type {
  AccessRecordView,
  AirSwitchCommitResult,
  AirSwitchPreview,
  AutostartStatus,
  CaView,
  DeleteResult,
  ExportSummary,
  FilterTestResult,
  ForwardPreset,
  HostKeyEntry,
  HostProfile,
  ImportSummary,
  KeyView,
  LogLine,
  OpenSshBinaryInfo,
  PortConflictReport,
  ProxySaveResult,
  ProxySnapshot,
  ProxyView,
  RouteTestResult,
  RuntimeSnapshots,
  SecretMeta,
  ShellSnapshot,
  StateSummary,
  TomlExportResult,
  TomlImportCommitResult,
  TomlImportPreview,
  Tunnel,
  TunnelChainTestResult,
  TunnelView,
  UpstreamProbeResult,
  UpstreamProfile,
  VaultCaMeta,
  VaultKeyMeta,
  VaultStatus,
} from "./types";

export interface CommandResults {
  vault_status: VaultStatus;
  create_vault: VaultStatus;
  unlock_vault: VaultStatus;
  unlock_vault_keyring: VaultStatus;
  set_vault_keyring: VaultStatus;
  lock_vault: VaultStatus;
  change_master_password: VaultStatus;
  import_key_pem: VaultKeyMeta;
  generate_key: VaultKeyMeta;
  rename_key: VaultKeyMeta;
  delete_key: DeleteResult;
  list_keys: KeyView[];
  set_password_secret: SecretMeta;
  import_mitm_ca: VaultCaMeta;
  rename_mitm_ca: VaultCaMeta;
  delete_mitm_ca: DeleteResult;
  list_mitm_cas: CaView[];
  delete_secret: DeleteResult;
  set_upstream_password: SecretMeta;
  list_proxies: ProxyView[];
  upsert_proxy: ProxySaveResult;
  delete_proxy: void;
  reorder_proxies: void;
  duplicate_proxy: ProxySaveResult;
  start_proxy: void;
  stop_proxy: void;
  restart_proxy: void;
  set_proxy_override: ProxySnapshot;
  get_proxy_logs: LogLine[];
  clear_proxy_logs: void;
  get_proxy_access_records: AccessRecordView[];
  test_route: RouteTestResult;
  test_upstream: UpstreamProbeResult;
  check_proxy_port_conflicts: PortConflictReport;
  list_profile_library: UpstreamProfile[];
  upsert_library_profile: UpstreamProfile;
  delete_library_profile: void;
  list_tunnels: TunnelView[];
  upsert_tunnel: Tunnel;
  delete_tunnel: DeleteResult;
  duplicate_tunnel: Tunnel;
  reorder_tunnels: void;
  start_tunnel: void;
  stop_tunnel: void;
  restart_tunnel: void;
  get_tunnel_logs: LogLine[];
  clear_tunnel_logs: void;
  approve_tunnel_host_key: void;
  reject_tunnel_host_key: void;
  test_tunnel_chain: TunnelChainTestResult;
  start_all_v2: void;
  stop_all_v2: void;
  get_state_summary: StateSummary;
  get_runtime_snapshots: RuntimeSnapshots;
  list_hosts: HostProfile[];
  list_forward_presets: ForwardPreset[];
  upsert_forward_preset: ForwardPreset;
  delete_forward_preset: void;
  restore_forward_presets: ForwardPreset[];
  upsert_host: HostProfile;
  delete_host: void;
  trust_tested_host_key: HostKeyEntry;
  list_host_key_pins: HostKeyEntry[];
  reset_host_key: boolean;
  import_known_host: HostKeyEntry;
  check_port_conflicts: PortConflictReport;
  test_filter_rules: FilterTestResult;
  check_openssh_binary: OpenSshBinaryInfo;
  export_config: ExportSummary;
  import_config: ImportSummary;
  preview_airswitch_import: AirSwitchPreview;
  commit_airswitch_import: AirSwitchCommitResult;
  preview_toml_import: TomlImportPreview;
  commit_toml_import: TomlImportCommitResult;
  export_proxy_toml: TomlExportResult;
  link_proxy_external_toml: ProxySaveResult;
  unlink_proxy_external_toml: ProxySaveResult;
  reload_proxy_external_toml: ProxySaveResult;
  get_autostart: AutostartStatus;
  set_autostart: AutostartStatus;
  shell_ready: ShellSnapshot;
  resolve_close: void;
}

export type CommandName = keyof CommandResults;
