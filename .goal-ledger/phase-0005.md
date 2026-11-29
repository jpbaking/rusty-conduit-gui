# phase-0005 — Fold MitmConfig.socks_block_web into the top-level field

- Status: done
- Owner: executor
- Depends on: phase-0003, phase-0004
- Goal: v2 `MitmConfig` has no `socks_block_web`; Proxies and Tunnels use only their top-level `socks_block_web`; saved configs and backups with the nested value keep it (moved up on load); the toggle leaves `MitmTab`.
- Done when: `## Verify` exits 0; `git grep -n "mitm.socks_block_web\|socks_block_web_in_mitm" -- crates src-tauri ':!src-tauri/ui/dist'` prints only the three doc comments (`model.rs` SessionProfile field, `storage.rs` `hoist_nested_socks_block_web`, `export.rs` `parse_export`).
- Pattern to follow: `/private/var/folders/93/n9wh5q3x6mz5b8cqn2rq7zkc0000gn/T/opencode/phase-0005.patch` (planner-verified in a scratch worktree at `96989c1`: clippy -D warnings clean, `cargo test --workspace` all ok, `npm run check` 0/0, `npm test` 101/101, `npm run build` OK)

## Context
- Decided (replaces the earlier `LegacyMitmConfig` idea): `MitmConfig` (shared by v1 and v2) drops `socks_block_web`; v1 `SessionProfile` gains a top-level `socks_block_web`. A `serde_json::Value` pass, `conduit_core::hoist_nested_socks_block_web`, moves `mitm.socks_block_web` up (OR with the top-level value) in `sessions`/`tunnels`/`proxies` before the typed parse. It runs in `storage::load_app_config` and, through `export.rs` `parse_export`, at the three backup parse sites (plain file, encrypted config-only, encrypted bundle). The next save writes only the top-level field.
- The OR-merges in `v2_mapping.rs`, `mapping.rs`, `proxy_manager.rs`, `reverse.rs`, `tunnel_manager.rs`, and the three `toml_io.rs` exports read only the top-level value; `EngineConfig.socks_block_web_in_mitm` is renamed `socks_block_web`.
- UI: `MitmConfig.socks_block_web` leaves `types.ts`; the toggle leaves `MitmTab` and moves to a new `SocksBlockWebCard.svelte`, shown under `ProxyListenersTab` (Proxy Listeners tab) and under `ReverseProxyTab` (Tunnel Proxy tab). The `docs/TODO.md` item is removed.
- Never run `cargo fmt` in this repository. Rebuild and commit `src-tauri/ui/dist/`.

## Scope
- In: exactly the 19 files in `/private/var/folders/93/n9wh5q3x6mz5b8cqn2rq7zkc0000gn/T/opencode/phase-0005.patch`, plus `src-tauri/ui/dist/**`
- Out: everything else

## Sub-tasks
1. [done] Apply the patch: `git apply /private/var/folders/93/n9wh5q3x6mz5b8cqn2rq7zkc0000gn/T/opencode/phase-0005.patch` — done when: it exits 0 and `git status --short` lists the 18 modified files and the new `SocksBlockWebCard.svelte`. If it does not apply, stop and escalate (do not hand-merge).
2. [done] Rust checks: `cargo clippy --workspace --all-targets --locked -- -D warnings` and `cargo test --workspace --locked` — done when: both exit 0 (record the `socks_block_web` test names that ran).
3. [done] UI: `(cd src-tauri/ui && npm run check && npm test && npm run build)`, then `git add -A src-tauri/ui/dist` — done when: it exits 0.
4. [done] (planner) Manual check in mock mode: the Proxy Listeners tab and the Tunnel Proxy tab show "SOCKS web blocking" and the toggle updates the draft; `MitmTab` no longer shows it — done when: observations recorded in `## Evidence`.

## Verify
```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
(cd src-tauri/ui && npm run check && npm test && npm run build)
```

## Escalate when
- An exported TOML or backup format would change shape for users (beyond dropping the nested key) → stop, set Status: needs-human — reason: the format difference.

## Log
- (append-only, one line per event)

## Evidence
- (append-only: command → observed result)
- git apply phase-0005.patch → exit 0; 18 modified + 1 new (SocksBlockWebCard.svelte)
- cargo clippy --workspace --all-targets --locked -- -D warnings → exit 0, no error/warning lines; cargo test --workspace --locked → exit 0, 25 `test result` lines all `ok` (planner recount; executor reported 26) / 0 failed; socks_block_web tests: storage::tests::socks_block_web_nested_in_a_v1_session_is_hoisted, toml_io::tests::toml_io_socks_block_web_is_top_level_only, storage::tests::socks_block_web_nested_in_mitm_loads_as_the_top_level_flag, toml_watcher::tests::merge_takes_socks_block_web_from_the_file, controller::export::tests::export_import_hoists_socks_block_web_nested_in_mitm
- UI (src-tauri/ui): `npm run check` → svelte-check found 0 errors and 0 warnings; `npm test` → ℹ pass 101, ℹ fail 0; `npm run build` → ✓ built in 400ms; `git add -A src-tauri/ui/dist` staged 2 renamed asset hashes + index.html (M)
- Planner sub-task 4 (headless Chrome over CDP against `npx vite` mock mode on the scratch worktree, which holds the same patch; script `p5-smoke.mjs` in the session temp dir): Proxy "Work" Listeners tab shows the "SOCKS web blocking" card, MITM tab text has no "SOCKS web blocking"; toggle false→true, "Save & Restart" enabled, after save no dirty Save button, re-selecting the Proxy reads true. Tunnel "Staging bastion" (running) and "Lab gateway" (stopped, button "Save") Proxy tab: same result (false→true, saved, re-selected → true). Tunnel MITM tab is hidden while Forward is off in both mock Tunnels; `MitmTab.svelte` no longer contains the "SOCKS web" text at all. Console errors/warnings/exceptions: none.
- Planner Done-when grep `git grep -n "mitm.socks_block_web\|socks_block_web_in_mitm" -- crates src-tauri ':!src-tauri/ui/dist'` → 3 doc comments only (model.rs:828, storage.rs:122, export.rs:198).
- Planner review: executor left the old phase text duplicated after the sub-task list and an Owner value the validator rejects; both fixed. dist asset hashes (`dist-js-Cy2kbiOx.js`, `index-DQFZpB2c.js`) equal the planner's scratch build.
