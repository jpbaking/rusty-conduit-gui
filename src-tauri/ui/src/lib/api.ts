// Typed client for every `src-tauri` command and event. Secret arguments are write-only: they
// are passed straight to Rust, never stored here, and never included in an error.

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { openUrl } from "@tauri-apps/plugin-opener";
import type {
  AccessRecordView,
  AirSwitchCommitResult,
  AirSwitchPreview,
  CliTomlFormat,
  TomlExportResult,
  TomlImportCommitResult,
  TomlImportPreview,
  AppErrorCode,
  AutostartStatus,
  ClipboardFallbackPayload,
  CloseChoice,
  DeleteResult,
  ExportSummary,
  FilterMode,
  FilterTestResult,
  GenerateAlgorithm,
  HostKeyEntry,
  ForwardPreset,
  HostProfile,
  ImportSummary,
  KeyId,
  KeySource,
  KeyView,
  LogLine,
  CaView,
  MitmCaId,
  MitmCaUpload,
  VaultCaMeta,
  OpenSshBinaryInfo,
  PortConflictReport,
  SecretMeta,
  SecretRef,
  ShellEventHandlers,
  ShellSnapshot,
  RuntimeSnapshots,
  StateSummary,
  TrayStatusPayload,
  Uuid,
  VaultKeyMeta,
  VaultStatus,
  ViewLogsPayload,
  Proxy,
  ProxyEvent,
  ProxyId,
  ProxySaveResult,
  ProxySnapshot,
  ProxyView,
  RouteInbound,
  RouteTestResult,
  Tunnel,
  TunnelChainTestResult,
  TunnelEvent,
  TunnelId,
  TunnelView,
  UpstreamProbeResult,
  UpstreamProfile,
  V2EventHandlers,
} from "./types";
import type { CommandName, CommandResults } from "./commands";

/** A failed command. `no_backend` means the page is running outside the desktop app. */
export class ApiError extends Error {
  readonly code: AppErrorCode | "no_backend" | "unknown";

  constructor(code: ApiError["code"], message: string) {
    super(message);
    this.name = "ApiError";
    this.code = code;
  }
}

function toApiError(raw: unknown): ApiError {
  if (raw instanceof ApiError) return raw;
  if (typeof raw === "object" && raw !== null && "code" in raw && "message" in raw) {
    const { code, message } = raw as { code: unknown; message: unknown };
    if (typeof code === "string" && typeof message === "string") {
      return new ApiError(code as AppErrorCode, message);
    }
  }
  return new ApiError("unknown", typeof raw === "string" ? raw : "The command failed.");
}

export function errorMessage(error: unknown): string {
  return toApiError(error).message;
}

/** True inside the Tauri webview. */
export const hasBackend = (): boolean =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

/**
 * Opens a web page in the default browser. The desktop app only allows the project's own pages
 * (`opener:allow-open-url` in `capabilities/default.json`); the dev preview opens a new tab.
 */
export async function openExternal(url: string): Promise<void> {
  try {
    if (hasBackend()) return await openUrl(url);
    window.open(url, "_blank", "noopener,noreferrer");
  } catch (error) {
    throw toApiError(error);
  }
}

async function call<K extends CommandName>(
  command: K,
  args?: Record<string, unknown>,
): Promise<CommandResults[K]> {
  try {
    if (hasBackend()) return await invoke<CommandResults[K]>(command, args);
    // The preview data is compiled out of production bundles.
    if (import.meta.env.DEV) {
      const { mockInvoke } = await import("./mock");
      return mockInvoke<CommandResults[K]>(command, args);
    }
    throw new ApiError("no_backend", "This page must run inside the desktop app.");
  } catch (error) {
    throw toApiError(error);
  }
}

export const api = {
  // Vault lifecycle.
  vaultStatus: () => call("vault_status"),
  createVault: (password: string, useKeyring: boolean) =>
    call("create_vault", { password, useKeyring }),
  unlockVault: (password: string) => call("unlock_vault", { password }),
  unlockVaultKeyring: () => call("unlock_vault_keyring"),
  setVaultKeyring: (enabled: boolean) => call("set_vault_keyring", { enabled }),
  /** Checks `current` against the vault file, so the vault need not be unlocked. */
  changeMasterPassword: (current: string, next: string) =>
    call("change_master_password", { current, new: next }),

  // Keys and write-only secrets.
  importKeyPem: (name: string, pem: string, passphrase: string | null, source: KeySource) =>
    call("import_key_pem", { name, pem, passphrase, source }),
  generateKey: (name: string, algorithm?: GenerateAlgorithm) =>
    call("generate_key", { name, algorithm: algorithm ?? null }),
  renameKey: (id: KeyId, name: string) => call("rename_key", { id, name }),
  deleteKey: (id: KeyId, force = false) => call("delete_key", { id, force }),
  listKeys: () => call("list_keys"),
  setPasswordSecret: (password: string, existing: SecretRef | null = null) =>
    call("set_password_secret", { existing, password }),
  deleteSecret: (secret: SecretRef, force = false) =>
    call("delete_secret", { secret, force }),

  // MITM CAs.
  importMitmCa: (name: string, upload: MitmCaUpload, passphrase: string | null) =>
    call("import_mitm_ca", { name, upload, passphrase }),
  renameMitmCa: (id: MitmCaId, name: string) => call("rename_mitm_ca", { id, name }),
  deleteMitmCa: (id: MitmCaId, force = false) => call("delete_mitm_ca", { id, force }),
  listMitmCas: () => call("list_mitm_cas"),

  // Sessions and hosts.
  getStateSummary: () => call("get_state_summary"),
  getRuntimeSnapshots: () => call("get_runtime_snapshots"),

  listHosts: () => call("list_hosts"),
  upsertHost: (host: HostProfile) => call("upsert_host", { host }),
  deleteHost: (id: Uuid) => call("delete_host", { id }),
  listForwardPresets: () => call("list_forward_presets"),
  upsertForwardPreset: (preset: ForwardPreset) =>
    call("upsert_forward_preset", { preset }),
  deleteForwardPreset: (id: Uuid) => call("delete_forward_preset", { id }),
  restoreForwardPresets: () => call("restore_forward_presets"),

  // Host keys and diagnostics.
  trustTestedHostKey: (id: Uuid, sha256: string) =>
    call("trust_tested_host_key", { id, sha256 }),
  listHostKeyPins: () => call("list_host_key_pins"),
  resetHostKey: (hopId: string, host: string, port: number) =>
    call("reset_host_key", { hopId, host, port }),
  /** Pins a hop's key from a `known_hosts` file at `path`, which the user must type. */
  importKnownHost: (hopId: string, host: string, port: number, path: string) =>
    call("import_known_host", { hopId, host, port, path }),

  // Editor helpers.
  checkPortConflicts: (tunnelId: TunnelId | null, bind: string, httpPort: number, socksPort: number) =>
    call("check_port_conflicts", { tunnelId, bind, httpPort, socksPort }),
  testFilterRules: (mode: FilterMode, rules: string[], target: string, allowRules?: string[]) =>
    call("test_filter_rules", {
      mode,
      rules,
      ...(allowRules !== undefined ? { allowRules } : {}),
      target,
    }),
  checkOpensshBinary: (sshBin?: string) =>
    call("check_openssh_binary", { sshBin: sshBin ?? null }),

  // Config export and import.
  exportConfig: (path: string, includeSecrets = false, passphrase: string | null = null) =>
    call("export_config", { path, includeSecrets, passphrase }),
  importConfig: (path: string, passphrase: string | null = null, replaceExisting = false) =>
    call("import_config", { path, passphrase, replaceExisting }),

  // U4: AirSwitch `.bak` and CLI `config.toml` import / export, External TOML link mode.
  previewAirswitchImport: (path: string) => call("preview_airswitch_import", { path }),
  /** Imports as a new Proxy, or into `targetProxyId`. Refused with `vault_locked` while locked. */
  commitAirswitchImport: (
    path: string,
    proxyName: string | null = null,
    targetProxyId: ProxyId | null = null,
  ) => call("commit_airswitch_import", { path, proxyName, targetProxyId }),
  /** `format` is detected from the file when `null`. */
  previewTomlImport: (path: string, format: CliTomlFormat | null = null) =>
    call("preview_toml_import", { path, format }),
  commitTomlImport: (path: string, format: CliTomlFormat | null = null, name: string | null = null) =>
    call("commit_toml_import", { path, format, name }),
  /** Writes the file owner-only when `path` is given; otherwise only returns the text. */
  exportProxyToml: (proxyId: ProxyId, format: CliTomlFormat, path: string | null = null) =>
    call("export_proxy_toml", { proxyId, format, path }),
  linkProxyExternalToml: (proxyId: ProxyId, path: string, debounceMs: number) =>
    call("link_proxy_external_toml", { proxyId, path, debounceMs }),
  unlinkProxyExternalToml: (proxyId: ProxyId) =>
    call("unlink_proxy_external_toml", { proxyId }),
  reloadProxyExternalToml: (proxyId: ProxyId) =>
    call("reload_proxy_external_toml", { proxyId }),

  // Proxies (v2).
  listProxies: () => call("list_proxies"),
  upsertProxy: (profile: Proxy) => call("upsert_proxy", { profile }),
  deleteProxy: (id: ProxyId) => call("delete_proxy", { id }),
  reorderProxies: (ids: ProxyId[]) => call("reorder_proxies", { ids }),
  duplicateProxy: (id: ProxyId) => call("duplicate_proxy", { id }),
  startProxy: (id: ProxyId) => call("start_proxy", { id }),
  stopProxy: (id: ProxyId) => call("stop_proxy", { id }),
  restartProxy: (id: ProxyId) => call("restart_proxy", { id }),
  /** A profile name (`direct` included), or `null` for Auto Switch. */
  setProxyOverride: (id: ProxyId, overrideProfile: string | null) =>
    call("set_proxy_override", { id, overrideProfile }),
  getProxyLogs: (id: ProxyId, limit: number | null = null, sinceSeq: number | null = null) =>
    call("get_proxy_logs", { id, limit, sinceSeq }),
  clearProxyLogs: (id: ProxyId) => call("clear_proxy_logs", { id }),
  getProxyAccessRecords: (id: ProxyId, limit: number | null = null, sinceSeq: number | null = null) =>
    call("get_proxy_access_records", { id, limit, sinceSeq }),
  /** Route Tester: evaluates `rawTarget` against the draft `proxy`. Needs no vault. */
  testRoute: (proxy: Proxy, rawTarget: string, inbound: RouteInbound) =>
    call("test_route", { proxy, rawTarget, inbound }),
  /** Test Upstream: dials `host:port` through one of the draft `proxy`'s profiles. */
  testUpstream: (proxy: Proxy, profileName: string, host: string, port: number, timeoutMs: number) =>
    call("test_upstream", { proxy, profileName, host, port, timeoutMs }),
  checkProxyPortConflicts: (
    proxyId: ProxyId | null,
    bind: string,
    httpPort: number,
    socksPort: number,
  ) => call("check_proxy_port_conflicts", { proxyId, bind, httpPort, socksPort }),

  // Profile Library (v2).
  listProfileLibrary: () => call("list_profile_library"),
  upsertLibraryProfile: (profile: UpstreamProfile) =>
    call("upsert_library_profile", { profile }),
  deleteLibraryProfile: (name: string) => call("delete_library_profile", { name }),
  /** Stores an upstream proxy password, or rotates `existing` to a new record. */
  setUpstreamPassword: (value: string, existing: SecretRef | null = null) =>
    call("set_upstream_password", { existing, value }),

  // Tunnels (v2).
  listTunnels: () => call("list_tunnels"),
  upsertTunnel: (profile: Tunnel) => call("upsert_tunnel", { profile }),
  /** Refuses without `force` while Proxies route through the Tunnel, listing them. */
  deleteTunnel: (id: TunnelId, force = false) => call("delete_tunnel", { id, force }),
  duplicateTunnel: (id: TunnelId) => call("duplicate_tunnel", { id }),
  reorderTunnels: (ids: TunnelId[]) => call("reorder_tunnels", { ids }),
  startTunnel: (id: TunnelId) => call("start_tunnel", { id }),
  stopTunnel: (id: TunnelId) => call("stop_tunnel", { id }),
  restartTunnel: (id: TunnelId) => call("restart_tunnel", { id }),
  getTunnelLogs: (id: TunnelId, limit: number | null = null, sinceSeq: number | null = null) =>
    call("get_tunnel_logs", { id, limit, sinceSeq }),
  clearTunnelLogs: (id: TunnelId) => call("clear_tunnel_logs", { id }),
  approveTunnelHostKey: (id: TunnelId, sha256: string) =>
    call("approve_tunnel_host_key", { id, sha256 }),
  rejectTunnelHostKey: (id: TunnelId) => call("reject_tunnel_host_key", { id }),
  /** An unknown key it stops at can be pinned with `trustTestedHostKey` and the Tunnel's id. */
  testTunnelChain: (id: TunnelId) => call("test_tunnel_chain", { id }),
  startAllV2: () => call("start_all_v2"),
  stopAllV2: () => call("stop_all_v2"),

  // Desktop shell.
  getAutostart: () => call("get_autostart"),
  setAutostart: (enabled: boolean) => call("set_autostart", { enabled }),
  shellReady: () => call("shell_ready"),
  resolveClose: (choice: CloseChoice) => call("resolve_close", { choice }),
};

/**
 * Attaches every shell listener and resolves once all are live, so the caller can then safely
 * call `shellReady`. If any listener fails, the ones already attached are removed.
 */
export async function subscribeShellEvents(handlers: ShellEventHandlers): Promise<UnlistenFn> {
  if (!hasBackend()) return () => {};

  const results = await Promise.allSettled([
    listen<TrayStatusPayload>("tray-status", (e) => handlers.onTrayStatus(e.payload)),
    listen<null>("runtime-lagged", () => handlers.onRuntimeLagged()),
    listen<ClipboardFallbackPayload>("clipboard-fallback", (e) =>
      handlers.onUiEvent({ event: "clipboard-fallback", payload: e.payload }),
    ),
    listen<ViewLogsPayload>("view-logs", (e) =>
      handlers.onUiEvent({ event: "view-logs", payload: e.payload }),
    ),
    listen<null>("unlock-vault", () => handlers.onUiEvent({ event: "unlock-vault" })),
    listen<null>("close-confirm", () => handlers.onUiEvent({ event: "close-confirm" })),
    listen<null>("quit-confirm", () => handlers.onUiEvent({ event: "quit-confirm" })),
    listen<{ message: string; is_warning: boolean }>("migration-notice", (e) =>
      handlers.onUiEvent({ event: "migration-notice", payload: e.payload }),
    ),
  ]);

  const attached: UnlistenFn[] = [];
  let failure: unknown;
  for (const result of results) {
    if (result.status === "fulfilled") attached.push(result.value);
    else failure ??= result.reason;
  }
  const unlistenAll = () => attached.forEach((unlisten) => unlisten());
  if (failure !== undefined) {
    unlistenAll();
    throw toApiError(failure);
  }
  return unlistenAll;
}

/** Attaches the v2 Proxy and Tunnel event listeners, with the same contract as above. */
export async function subscribeV2Events(handlers: V2EventHandlers): Promise<UnlistenFn> {
  if (!hasBackend()) return () => {};

  const onProxy = (e: { payload: ProxyEvent }) => handlers.onProxyEvent(e.payload);
  const results = await Promise.allSettled([
    listen<ProxyEvent>("proxy-state-changed", onProxy),
    listen<ProxyEvent>("proxy-reloaded", onProxy),
    listen<ProxyEvent>("proxy-override-changed", onProxy),
    listen<TunnelEvent>("tunnel-state-changed", (e) => handlers.onTunnelEvent(e.payload)),
  ]);

  const attached: UnlistenFn[] = [];
  let failure: unknown;
  for (const result of results) {
    if (result.status === "fulfilled") attached.push(result.value);
    else failure ??= result.reason;
  }
  const unlistenAll = () => attached.forEach((unlisten) => unlisten());
  if (failure !== undefined) {
    unlistenAll();
    throw toApiError(failure);
  }
  return unlistenAll;
}
