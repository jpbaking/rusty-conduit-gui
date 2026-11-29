# phase-0002 — Change revision in the controller and an event-driven tray bridge (P-14, part 1)

- Status: done
- Owner: executor
- Depends on: none
- Goal: `AppController` publishes a `u64` revision that goes up after every config save and vault state change, the tray bridge rebuilds its menu only after such a change or a Proxy/Tunnel event (no idle `AppConfig` clones or `stat` calls every 2 s), and the tray's `rule_count` includes the `[routing.http]` and `[routing.socks]` rules.
- Done when: the `## Verify` block exits 0, including the new tests `config_revision_counts_config_saves_and_vault_changes` and `tray_bridge_redraws_on_vault_lock_without_runtime_events`.
- Pattern to follow: `src-tauri/src/tray_bridge.rs:742` (`tray_bridge_redraws_on_proxy_events`) for the new tray test; `src-tauri/src/controller.rs:388` (`subscribe_proxy_events`) for the new subscribe method.

## Context
- `mutate_config` (`src-tauri/src/controller.rs:420`) is the only writer of the in-memory config. Vault status (`initialized`, `unlocked`, `keyring`) changes only in `set_vault_keyring`, `create_vault`, `change_master_password`, `unlock_with`, and `lock_vault`. Secret writes do not change vault status and need no bump.
- Decided design: one `tokio::sync::watch::Sender<u64>` in `Inner`. `send_modify` works with no receivers, and `watch::Receiver::changed()` never lags, so no change is lost.
- The tray's 2 s tick stays, but only to recheck `backend.host_status()` (a cheap cached read) after the login wait; the menu is rebuilt only when `dirty`. Proxy and Tunnel runtime transitions already raise events, so those keep redrawing the menu.
- `RoutingTablesConfig` is re-exported from the engine, so no method can be added to it; reuse the private `rule_count` helper in `src-tauri/src/controller/import_export.rs:130`.
- Never run `cargo fmt` in this repository.
- The planner pre-verified this phase in a scratch worktree on top of the earlier phases (clippy clean, its tests and the UI gates passed). The exact change is `/tmp/rcg-4b-patches/phase-0002.patch`. Each sub-task applies part of it with `git apply --include=<path>`; never hand-edit those files instead. If the patch file is missing or `git apply` reports an error, escalate.

## Scope
- In: `src-tauri/src/controller.rs`, `src-tauri/src/tray_bridge.rs`, `src-tauri/src/controller/import_export.rs` (only the visibility of `rule_count`)
- Out: `src-tauri/src/commands.rs`, `src-tauri/ui/**`, `crates/**`, every other file under `src-tauri/src/controller/`

## Sub-tasks
1. [done] Revision counter in `AppController` (`changes` watch sender, `subscribe_changes`, `config_revision`, `bump_revision`, bumps in `mutate_config`, `lock_vault`, `set_vault_keyring`, `create_vault`, `change_master_password`, `unlock_with`, and test `config_revision_counts_config_saves_and_vault_changes`): run `git apply --include=src-tauri/src/controller.rs /tmp/rcg-4b-patches/phase-0002.patch` — done when: `cargo test -p rusty-conduit-gui --locked config_revision` passes.
2. [done] Confirm the bump sites from sub-task 1: `git grep -c bump_revision src-tauri/src/controller.rs` prints `src-tauri/src/controller.rs:7` (one definition, six calls) — done when: the count is 7.
3. [done] `rule_count` helper made `pub(crate)`: run `git apply --include=src-tauri/src/controller/import_export.rs /tmp/rcg-4b-patches/phase-0002.patch` — done when: `cargo check -p rusty-conduit-gui --locked` passes.
4. [done] Event-driven tray bridge (dirty flag, `changes.changed()` arm, `rule_count` fix, new `REFRESH_INTERVAL` doc, and test `tray_bridge_redraws_on_vault_lock_without_runtime_events`): run `git apply --include=src-tauri/src/tray_bridge.rs /tmp/rcg-4b-patches/phase-0002.patch` — done when: `cargo test -p rusty-conduit-gui --locked tray_bridge` passes and `git grep -n 'routing.rules.len()' src-tauri/src/tray_bridge.rs` prints nothing.
5. [done] Run the `## Verify` block and record each command's result in `## Evidence` — done when: every command exits 0.

## Verify
```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test -p rusty-conduit-gui --locked
RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked
test -z "$(git grep -n 'routing.rules.len()' src-tauri/src/tray_bridge.rs)"
```

## Escalate when
- An existing `tray_bridge_*` test fails or hangs after sub-task 4 → stop, set Status: needs-human — reason: name the test and paste its output; do not change the test.
- `TrayMenuModel` has no `vault_locked` field, or `MockTrayBackend::last_model` does not exist → stop, set Status: needs-human — reason: paste the compiler error.
- A config or vault-status writer exists that is not listed in `## Context` (for example a second `*config =` assignment) → stop, set Status: needs-human — reason: give its `path:line`.

- `/tmp/rcg-4b-patches/phase-0002.patch` is missing or `git apply` reports an error → stop, set Status: needs-human — reason: paste the `git apply` output; do not edit the files by hand.

## Log
- (append-only, one line per event)
- planner: replaced the per-file code instructions with the pre-verified patch; differences from the drafted wording: the test binds `let changes` (not `mut`, `has_changed` takes `&self`), and sub-task 5 (the tray test) is now part of sub-task 4's patch

## Evidence
- (append-only: command → observed result)
- sub-task 1: `git apply --include=src-tauri/src/controller.rs /tmp/rcg-4b-patches/phase-0002.patch` → applied cleanly; `cargo test -p rusty-conduit-gui --locked config_revision` → 1 passed; 0 failed (config_revision_counts_config_saves_and_vault_changes)
- sub-task 2: `git grep -c bump_revision src-tauri/src/controller.rs` → src-tauri/src/controller.rs:7 (def at :410, calls at :446,:558,:597,:654,:709,:740)
- sub-task 3: `git apply --include=src-tauri/src/controller/import_export.rs /tmp/rcg-4b-patches/phase-0002.patch` → applied cleanly; `cargo check -p rusty-conduit-gui --locked` → exit 0
- sub-task 4: `git apply --include=src-tauri/src/tray_bridge.rs /tmp/rcg-4b-patches/phase-0002.patch` → applied cleanly; `git grep -n 'routing.rules.len()' src-tauri/src/tray_bridge.rs` → none; `cargo test -p rusty-conduit-gui --locked tray_bridge` → 16 passed; 0 failed (incl. tray_bridge_redraws_on_vault_lock_without_runtime_events)
- Verify `cargo clippy --workspace --all-targets --locked -- -D warnings` → exit 0
- Verify `cargo test -p rusty-conduit-gui --locked` → exit 0; lib 168 passed; 0 failed, secret_leak_scan 6 passed; 0 failed
- Verify `RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked` → exit 0
- Verify `test -z "$(git grep -n 'routing.rules.len()' src-tauri/src/tray_bridge.rs)"` → PASS (empty)
