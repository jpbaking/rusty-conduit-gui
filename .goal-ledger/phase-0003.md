# phase-0003 — get_runtime_snapshots and a revision-driven UI poll (P-14, part 2)

- Status: done
- Owner: executor
- Depends on: phase-0002
- Goal: A new `get_runtime_snapshots` command returns the config revision, vault status, and every Proxy and Tunnel runtime snapshot (no saved profiles), and the Manage Window's 2 s `pollRuntime` uses it alone, reloading the profile lists only when the revision differs from the one they were loaded at.
- Done when: the `## Verify` block exits 0 and `git grep -n getStateSummary src-tauri/ui/src/lib/stores.svelte.ts` prints nothing.
- Pattern to follow: `src-tauri/src/commands.rs:181` (`get_state_summary` command) and `src-tauri/src/controller.rs:495` (`get_state_summary` method).

## Context
- Today `pollRuntime` (`src-tauri/ui/src/lib/stores.svelte.ts:497`) calls `get_state_summary`, `list_proxies`, and `list_tunnels` every 2 s, serializing every saved Proxy (possibly thousands of routing rules) only to copy out the runtime snapshots, and it detects external edits only by comparing counts.
- `config_revision` comes from phase-0002 (`AppController::config_revision`). The controller reads it before the snapshots, and the UI reads it before loading the lists, so a save racing either read shows up as a newer revision on the next poll instead of being missed.
- Decided: `refresh()` and `refreshV2()` both record the revision. `get_state_summary` stays registered and in `api.ts`; only the store stops calling it. The mock returns a constant revision of `0`, so mock mode never auto-reloads.
- `ProxySnapshot` and `TunnelSnapshot` already derive `Serialize` and carry their `id`. Never run `cargo fmt` in this repository.
- The planner pre-verified this phase in a scratch worktree on top of the earlier phases (clippy clean, its tests and the UI gates passed). The exact change is `/tmp/rcg-4b-patches/phase-0003.patch`. Each sub-task applies part of it with `git apply --include=<path>`; never hand-edit those files instead. If the patch file is missing or `git apply` reports an error, escalate.

## Scope
- In: `src-tauri/src/controller.rs`, `src-tauri/src/commands.rs`, `src-tauri/ui/src/lib/types.ts`, `src-tauri/ui/src/lib/api.ts`, `src-tauri/ui/src/lib/mock.ts`, `src-tauri/ui/src/lib/stores.svelte.ts`, `src-tauri/ui/dist/**` (rebuilt output)
- Out: `src-tauri/src/tray_bridge.rs`, `crates/**`, `src-tauri/ui/src/lib/components/**`, every other file

## Sub-tasks
1. [done] `RuntimeSnapshots` struct and `AppController::get_runtime_snapshots`: run `git apply --include=src-tauri/src/controller.rs /tmp/rcg-4b-patches/phase-0003.patch` — done when: `cargo check -p rusty-conduit-gui --locked` passes.
2. [done] `get_runtime_snapshots` command, its registration, its `ALL_COMMANDS` entry, and the four IPC assertions: run `git apply --include=src-tauri/src/commands.rs /tmp/rcg-4b-patches/phase-0003.patch` — done when: `cargo test -p rusty-conduit-gui --locked every_ipc_command` passes.
3. [done] Frontend types, API, and mock for `get_runtime_snapshots`: run `git apply --include=src-tauri/ui/src/lib/types.ts --include=src-tauri/ui/src/lib/api.ts --include=src-tauri/ui/src/lib/mock.ts /tmp/rcg-4b-patches/phase-0003.patch` — done when: `(cd src-tauri/ui && npm run check)` exits 0.
4. [done] Revision-driven store poll (`#configRevision`, revision read first in `refresh()`/`refreshV2()`, new `pollRuntime` body, `#mergeV2Runtime` over snapshots): run `git apply --include=src-tauri/ui/src/lib/stores.svelte.ts /tmp/rcg-4b-patches/phase-0003.patch`, then `(cd src-tauri/ui && npm run build)` — done when: `(cd src-tauri/ui && npm run check && npm test && npm run build)` exits 0, `git grep -n getStateSummary src-tauri/ui/src/lib/stores.svelte.ts` prints nothing, and `git status --short src-tauri/ui/dist` shows the rebuilt output (stage all of `src-tauri/ui/dist`, including deleted and new asset files).
5. [done] Run the `## Verify` block and record each command's result in `## Evidence` — done when: every command exits 0.

## Verify
```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test -p rusty-conduit-gui --locked
(cd src-tauri/ui && npm run check && npm test && npm run build)
test -z "$(git grep -n getStateSummary src-tauri/ui/src/lib/stores.svelte.ts)"
```

## Escalate when
- `ProxyManager::snapshots` or `TunnelManager::snapshots` is missing or not `pub` → stop, set Status: needs-human — reason: paste the compiler error.
- `svelte-check` reports an error in a file outside `## Scope` (for example a component that used `#mergeV2Runtime`-shaped data) → stop, set Status: needs-human — reason: paste the error.
- The `every_ipc_command` test fails on a line other than the four added ones → stop, set Status: needs-human — reason: paste the failure.

- `/tmp/rcg-4b-patches/phase-0003.patch` is missing or `git apply` reports an error → stop, set Status: needs-human — reason: paste the `git apply` output; do not edit the files by hand.

## Log
- (append-only, one line per event)
- planner: replaced the per-file code instructions with the pre-verified patch; same content as drafted, with the long `use crate::controller::{...}` line wrapped by hand

## Evidence
- (append-only: command → observed result)
- sub-task 1: `git apply --include=src-tauri/src/controller.rs /tmp/rcg-4b-patches/phase-0003.patch` → applied cleanly; `cargo check -p rusty-conduit-gui --locked` → exit 0
- sub-task 2: `git apply --include=src-tauri/src/commands.rs /tmp/rcg-4b-patches/phase-0003.patch` → applied cleanly; `cargo test -p rusty-conduit-gui --locked every_ipc_command` → 1 passed; 0 failed
- sub-task 3: `git apply --include=src-tauri/ui/src/lib/types.ts --include=src-tauri/ui/src/lib/api.ts --include=src-tauri/ui/src/lib/mock.ts /tmp/rcg-4b-patches/phase-0003.patch` → applied cleanly; `(cd src-tauri/ui && npm run check)` → exit 0 (0 errors, 0 warnings)
- sub-task 4: `git apply --include=src-tauri/ui/src/lib/stores.svelte.ts /tmp/rcg-4b-patches/phase-0003.patch` → applied cleanly; `(cd src-tauri/ui && npm run check && npm test && npm run build)` → exit 0; `git grep -n getStateSummary src-tauri/ui/src/lib/stores.svelte.ts` → none; dist rebuilt (2 asset renames + index.html) and staged
- Verify `cargo clippy --workspace --all-targets --locked -- -D warnings` → exit 0
- Verify `cargo test -p rusty-conduit-gui --locked` → exit 0; lib 168 passed; 0 failed, secret_leak_scan 6 passed; 0 failed
- Verify `(cd src-tauri/ui && npm run check && npm test && npm run build)` → exit 0
- Verify `test -z "$(git grep -n getStateSummary src-tauri/ui/src/lib/stores.svelte.ts)"` → PASS (empty)
