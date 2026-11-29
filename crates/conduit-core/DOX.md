# crates/conduit-core

Sub-root: Cargo workspace member crate `conduit-core`.

## Purpose
UI-agnostic data model for Proxies and Tunnels (plus the legacy v1 session model, kept only as migration input): validation, mapping into `rusty-conduit-engine` option types, import/export of external formats, and atomic JSON persistence.

## Ownership
Owns everything under `crates/conduit-core/`. Inherits all root DOX rules and adds the local rules below. Secrets storage is owned by `../conduit-vault`; running Tunnels and Proxies is owned by `../conduit-runtime`.

## Local Contracts
- Pure data and logic: no network, no process spawning, no UI code. Other crates and `src-tauri` depend on this one, so it must not depend on them.
- Profiles reference secrets only by opaque vault UUIDs; never store secret values in models.
- Validation mirrors the `rusty-conduit` CLI family's `FATAL` config rules; keep it aligned with the engine version pinned in the workspace `Cargo.toml`.
- `known_hosts_import.rs` only parses text it is handed; it never opens `~/.ssh/known_hosts`.
- `toml_io.rs` mirrors each CLI's `FileConfig` shape and rejects unknown keys, as the CLIs do. Per-rule `RoutingRule::bypass_mitm` round-trips as `bypass_mitm = true` in `rusty-conduit-switch`'s `[[routing.rules]]`. `error_page` is accepted on import with a warning (the app serves its built-in page) and never exported.
- Export never writes a synthetic `@tunnel:` / `@forward:` target, which no CLI accepts. `rusty-conduit-ssh` export takes a default of exactly one `@tunnel:<id>` (or a legacy `tunnel` profile). `rusty-conduit-switch` export renames each synthetic target to profile `tunnel-<tunnel id>` / `forward-<forward id>` in routing and composite slots, and writes it as a commented placeholder (`socks5 127.0.0.1:1080` for a tunnel; the forward's `http`/`socks5` listener for a forward) plus a setup note.
- MITM upstream TLS verification (`MitmUpstreamTlsMode`: `strict` / `allowlist` / `insecure_all`) maps to the engine's `UpstreamTlsVerification` in `mapping.rs::mitm_upstream_tls`; an empty allowlist verifies strictly. `MitmConfig::bypass_hosts` (hosts never intercepted) maps to `MitmOptions::bypass_hosts` via `mapping.rs::mitm_bypass_hosts` for v1 sessions, Tunnels, and Proxies. `insecure_hosts` and `bypass_hosts` entries must parse as `FilterRule`s whenever MITM is active. `[mitm] insecure` / `insecure_hosts` / `bypass_hosts` are written on export for every CLI; on import MITM stays off (its CA is in the Vault), so they are only reported as warnings.
- Every write in `storage.rs` is atomic (temp file, `sync_all`, rename).

## Verification
- `cargo test -p conduit-core`
- `cargo clippy -p conduit-core --all-targets -- -D warnings`

## Feature Map
- **v1 session model** — legacy `SessionProfile` (migration input only; `AppConfig.sessions` is read, never written), host, filter, and log models; validation; mapping into `EngineConfig` (Tunnels reuse it). Start: `src/model.rs`. Files: `src/validate.rs`, `src/mapping.rs`, `src/lib.rs`.
- **v2 Tunnel / Proxy model** — `Tunnel` (with optional forward proxy, filters, MITM, and `-L` proxy-tagged forwards), `Proxy`, `UpstreamProfile` (including `tunnel-forward` targets), and routing (the engine's routing config types under the GUI's names, written in full by `serialize_routing_full`); validation; mapping into engine `RoutingInput` / `EngineConfig`. Start: `src/v2_model.rs`. Files: `src/v2_validate.rs`, `src/v2_mapping.rs`, `src/model.rs`.
- **v1 → v2 data migration** — one-way split of each v1 session into a Tunnel and a Proxy, at any schema version (v0.1.0 files and sessions a v0.2 beta saved into schema-2 files), on load and on backup import. Start: `src/migrate_v2.rs`.
- **Atomic persistence** — `config.json` and app-owned `known_hosts.json`. Start: `src/storage.rs`.
- **CLI `config.toml` import/export** — for `rusty-conduit`, `rusty-conduit-ssh`, and `rusty-conduit-switch`. Start: `src/toml_io.rs`.
- **AirSwitch / ZeroOmega / SwitchyOmega `.bak` import** — browser-extension backups into a v2 Proxy through the engine's importer (`rusty_conduit_engine::import`: nested SwitchProfile / VirtualProfile / rule-list flattening), keeping AirSwitch colors, extracting inline passwords for the Vault, and warning about every profile it does not import on its own. Start: `src/airswitch_import.rs`.
- **Manual known_hosts import** — parse an OpenSSH `known_hosts` file the user picked. Start: `src/known_hosts_import.rs`.

## Child DOX Index
- (none)
