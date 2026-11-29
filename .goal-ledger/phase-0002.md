# phase-0002 — src-tauri and conduit-tray stop using the v1 stack; migrate leftover sessions

- Status: done
- Owner: planner
- Depends on: phase-0001
- Goal: No code in `src-tauri` or `crates/conduit-tray` references `SessionManager`, `SessionSnapshot`, `RuntimeError`, or a v1 session command; shared host, host-key, and port-conflict features keep working for Tunnels; and sessions left in a schema-2 config or a restored backup are migrated instead of silently stranded.
- Done when: `## Verify` exits 0 and `git grep -n -E "manager\(\)|SessionManager|SessionSnapshot|RuntimeError|start_session|list_sessions" -- src-tauri/src src-tauri/tests crates/conduit-tray` prints nothing.
- Pattern to follow: `src-tauri/src/controller/tunnels.rs` (shape of a v2 controller module)

## Context
- Decisions already made:
  - Delete the commands `list_sessions`, `upsert_session`, `delete_session`, `duplicate_session`, `promote_hop_to_host`, `start_session`, `stop_session`, `restart_session`, `get_session_logs`, `clear_session_logs`, `approve_host_key`, `reject_host_key`, `test_chain`, `start_all`, `stop_all` (the tray's "Start/Stop all" moves to `start_all_v2`/`stop_all_v2`).
  - Keep and move to a new `src-tauri/src/controller/hosts.rs`: hosts CRUD, `trust_tested_host_key`, `list_host_key_pins`, `reset_host_key`, `import_known_host`, and `HopTestResult`. `upsert_host`/`delete_host` today only rewrite hops inside `config.sessions`; make them rewrite Tunnel hops instead (this closes the gap rather than deleting the behavior).
  - Keep `get_state_summary` without `sessions` / `session_count` (the next goal replaces its polling use).
  - Rewrite `check_port_conflicts` (`controller/parity.rs:175-220`) against Tunnel snapshots and `config.tunnels`.
  - Drop the `runtime-event` / `runtime-lagged` channel (`src-tauri/src/lib.rs` `forward_runtime_events`); `AppError::Runtime` goes with `RuntimeError`.
  - `AppConfig.sessions` stays for deserialization, gains `#[serde(default, skip_serializing_if = "Vec::is_empty")]`, and is always empty after load.
  - Leftover sessions: add `conduit_core::migrate_v2::migrate_leftover_sessions(&mut AppConfig) -> usize` that converts sessions in a schema-2 document exactly like `migrate_v1_sessions` (same backup-file rule on first write); call it from `load_or_migrate_app_config` and from the backup-import `prepare` step (`controller/export.rs:304`). Tunnel/Proxy name collisions get the same suffixing `duplicate_tunnel` uses.
  - conduit-tray: delete `StartSession`/`StopSession`/`RestartSession`/`ViewLogs`, `TrayState.sessions`, `TrayMenuModel.sessions`, `TraySessionEntry`, `from_snapshots`, `session_entry`, `Health::of_session`; keep `status_text`, `needs_attention`, `copy_items`.
- `SessionManager` itself stays compiled in `conduit-runtime` until phase-0003; this phase only stops using it. Never run `cargo fmt` in this repository.

## Scope
- In: `src-tauri/src/**`, `src-tauri/tests/**`, `crates/conduit-tray/**`, `crates/conduit-core/src/migrate_v2.rs`, `crates/conduit-core/src/model.rs` (only the `sessions` serde attributes), `src-tauri/DOX.md`, `crates/conduit-tray/DOX.md`, `crates/conduit-core/DOX.md`
- Out: `crates/conduit-runtime/**`, `src-tauri/ui/**`

## Sub-tasks
1. [done] Add `migrate_leftover_sessions` with tests (schema-2 file with one session → one Tunnel (+ Proxy), sessions empty, backup written once; name collision suffixed) and wire it into `load_or_migrate_app_config` and backup import — done when: `cargo test -p conduit-core --locked migrate` passes.
2. [done] Create `controller/hosts.rs` with the kept host and host-key code; make host upsert/delete rewrite Tunnel hops; rewrite `check_port_conflicts` against Tunnels — done when: `cargo test -p rusty-conduit-gui --locked hosts parity` passes.
3. [done] Delete the v1 controller code (`controller/sessions.rs` remainder, `Inner.manager`, `manager()`, `sync_profiles`, `subscribe_events`, the manager branch of `known_hosts_autosave` and `notify_system_wake`, `on_vault_unlocked` session parts, `AuthChanges.sessions` / usage `sessions` in `keys.rs` / `mitm_ca.rs`, session paths in `export.rs`) and the v1 commands from `commands.rs` (handlers, `ipc_handler!`, `ALL_COMMANDS`, the IPC test's session steps) — done when: `cargo test -p rusty-conduit-gui --locked` passes.
4. [done] Remove the v1 entries from conduit-tray and `tray_bridge.rs` / `tray_tauri.rs` (Start/Stop all call only the v2 functions; tray tests rebuilt without sessions) — done when: `cargo test -p conduit-tray --locked` and `RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked` pass.
5. [done] Trim `secret_leak_scan.rs` to the v2 paths, keeping every v2 canary check — done when: `cargo test -p rusty-conduit-gui --locked --test secret_leak_scan` passes and the number of canary assertions on v2 paths is unchanged.
6. [done] Update the touched DOX.md files (`src-tauri/DOX.md:33`, `crates/conduit-tray/DOX.md:20`, `crates/conduit-core/DOX.md` leftover-migration note) — done when: `git grep -n -i session -- src-tauri/DOX.md crates/conduit-tray/DOX.md` shows only migration-related lines.

## Verify
```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked
test -z "$(git grep -n -E 'manager\(\)|SessionManager|SessionSnapshot|RuntimeError|start_session|list_sessions' -- src-tauri/src src-tauri/tests crates/conduit-tray)"
```

## Escalate when
- A v1-only behavior turns out to be reachable from a v2 flow in a way not listed in `## Context` → stop, set Status: needs-human — reason: describe the flow.
- Leftover-session migration would overwrite or drop existing Tunnel/Proxy data → stop, set Status: needs-human — reason: the conflicting case.

## Log
- begun by planner
- sub-task 1 (deviation, planner decision): instead of a separate `migrate_leftover_sessions`, `migrate_v1_sessions` now converts sessions at any schema version (its early return only skipped schema-2 documents); `load_or_migrate_app_config` migrates whenever sessions exist; backup import calls it unconditionally. No name suffixing: v2 Tunnel/Proxy names need not be unique (duplicate_tunnel does not enforce it either). `AppConfig.sessions` is `skip_serializing_if = "Vec::is_empty"`
- sub-task 2: `controller/sessions.rs` → `controller/hosts.rs` (hosts, pins, import_known_host, trust_tested_host_key, HopTestResult); host upsert/delete rewrite linked Tunnel hops and sync the TunnelManager. `check_port_conflicts` takes `tunnel_id: Option<TunnelId>` (JS key `tunnelId`), skips the edited Tunnel's own saved and live listeners (it previously reported a saved Tunnel against itself), and counts other Tunnels' proxy ports and local forwards
- sub-task 3: removed 15 v1 commands, `AppError::Runtime`, the `runtime-event` channel (`runtime-lagged` stays: the v2 Proxy/Tunnel forwarders emit it), `Usage.sessions`, `ExportSummary.session_count`, `ImportSummary.sessions_*`, `StateSummary.sessions`/`session_count` (StateSummary moved to controller.rs)
- found and fixed pre-existing v2 gaps where the removed session code had no Tunnel twin: `ca_usage` and forced `delete_mitm_ca` ignored Tunnel MITM CAs (now listed, cleared, the running Tunnel stopped, runtime synced); plain-file import never stripped an untrusted MITM CA reference from a Tunnel; encrypted import never remapped a Tunnel's MITM CA to its restored id; replacing a host on import updated only session hops (now Tunnel hops, synced)
- sub-task 4: tray model, ksni and Tauri menus without sessions; Health::of_session → of_tunnel; Start/Stop All call only the v2 functions; `run_bridge` now ends when both the Proxy and Tunnel event streams close (it ended on the v1 event bus before)
- sub-task 5: ported (not trimmed) the session leak tests to Tunnels: `tunnel_logs_and_failure_states_hold_no_secrets` keeps every canary check (host-key prompt, auth failure, changed key, MITM CA staging); exports seed a Tunnel
- tests rewritten against Tunnels: hosts, parity port checks, keys, mitm_ca, export (seed is now a MITM Tunnel; v2 export tests count 2 Tunnels), controller, tray_bridge, IPC (main test asserts ALL_COMMANDS ⊆ called, since it also drives a few Tunnel commands)
- root DOX.md Legacy v1 Feature Map entry still names the deleted `controller/sessions.rs`; phase-0003 sub-task 5 rewrites that entry
- closed by planner

## Evidence
- `cargo test -p conduit-core --locked migrate` → 9 passed (incl. schema_2_leftover_sessions_are_migrated_next_to_existing_tunnels)
- `cargo clippy --workspace --all-targets --locked -- -D warnings` → exit 0
- `cargo test --workspace --locked` → all suites ok (src-tauri lib 165, conduit-core 161, secret_leak_scan 6, e2e_tunnels 9, openssh_tunnels 9, …), 0 failed
- `RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked` (macOS) → exit 0
- `docker run rust:1-bookworm … cargo clippy -p conduit-tray --all-targets -- -D warnings && cargo test -p conduit-tray` → clean; 26 + 1 passed (ksni menu tests on Linux)
- v1 grep from `## Verify` → empty
