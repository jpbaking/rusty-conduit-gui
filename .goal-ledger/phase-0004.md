# phase-0004 — notify-driven external TOML watcher

- Status: done
- Owner: planner
- Depends on: phase-0003
- Goal: Replace the 250 ms polling loop in `crates/conduit-runtime/src/toml_watcher.rs` with `notify` file events, keeping `spawn_toml_watcher`'s signature, `TomlWatchEvent`, `clamp_debounce`, and the settle-then-report semantics, and handling Kubernetes `..data` symlink swaps with a bounded max-wait debounce.
- Done when: every command in `## Verify` exits 0; `toml_watcher.rs` has no fixed-interval polling loop on the event path; the existing watcher tests pass and new ones cover an atomic rename-over save and a `..data` symlink swap.
- Pattern to follow: `../rusty-conduit-switch/src/reload.rs` (`spawn_watcher`: parent-directory watcher, file-name relevance filter, debounce)

## Context
M-02 (roadmap: event-driven watcher shared in pattern with switch, extended for `..data` symlink updates and a bounded max-wait debounce). The module doc's "no OS file-notification crates" note is superseded by this roadmap decision; `notify` adds no crypto crates (the pure-Rust crypto check must still pass). Semantics to keep: report `Changed(bytes)` only when the bytes differ from the last report and have settled (two reads agree after a quiet window clamped to `MIN_DEBOUNCE_MS..=MAX_DEBOUNCE_MS`), report `Unreadable` once until the file can be read again, stop on the handle's cancellation. Watch the parent directory non-recursively (editors and ConfigMaps replace files); treat events on the file name or on `..data` as relevant; cap the wait after the first event so a continuous stream of writes still reports. If the OS watcher cannot start, fall back to `notify`'s `PollWatcher` at the debounce window and log it, so exotic filesystems keep working. Never run `cargo fmt` in this repo.

## Scope
- In: `crates/conduit-runtime/src/toml_watcher.rs`, `crates/conduit-runtime/Cargo.toml`, root `Cargo.toml` (`[workspace.dependencies]` `notify`), `Cargo.lock`, `crates/conduit-runtime/DOX.md` (the External TOML link line), `docs/` (the link-mode section, if it mentions polling)
- Out: `merge_external_toml*` / `read_external_toml` behavior, `src-tauri/ui/`, every other crate

## Sub-tasks
1. [done] `notify` workspace dependency (the version switch uses) and the event-driven watcher with relevance filter, bounded max-wait debounce, and `PollWatcher` fallback — done when: `cargo build --workspace --locked` succeeds after one `cargo update -p notify`-free `cargo build` that adds `notify` to `Cargo.lock`.
2. [done] Tests: existing watcher tests pass; add rename-over-save and `..data` symlink-swap tests (Unix-only for the symlink test) — done when: `cargo test --locked -p conduit-runtime toml_watcher` passes.
3. [done] DOX and docs lines (no more "polls") — done when: `grep -c 'polls' crates/conduit-runtime/DOX.md` prints `0`.

## Verify
```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 scripts/check-pure-rust-crypto.py
uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py
RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked
(cd src-tauri/ui && npm run check && npm test)
git diff --exit-code HEAD -- src-tauri/ui
```

## Escalate when
- `notify` pulls a crypto crate or anything the pure-Rust crypto check rejects → stop; ask the user.

## Log
- (append-only, one line per event)
- sub-task 1: `notify = "6"` workspace dependency (switch's version) for conduit-runtime; `spawn_toml_watcher` keeps its signature and `TomlWatchEvent` / `clamp_debounce`; it watches the parent directory non-recursively, treats events on the file name or `..data` (and path-less rescans) as relevant, waits a quiet window bounded by `MAX_WAIT_WINDOWS` (4) windows after the first event, then reads and reports changed bytes (Unreadable once until readable again); falls back to `notify::PollWatcher` at the window, and to a plain window ticker if no watcher can start; the first read still counts as a change
- sub-task 2: existing watcher test unchanged and passing; new `watcher_sees_a_save_that_renames_over_the_file` and (Unix) `watcher_follows_a_configmap_data_symlink_swap`; passed 3/3 runs on macOS and on Linux (Docker rust:1-bookworm, inotify)
- sub-task 3: conduit-runtime DOX line no longer says "polls"; no user doc described the polling
- notify adds only file-event backends, mio 0.8, and the windows-sys 0.48 family to Cargo.lock (same as rusty-conduit-switch); PURE_RUST_CRYPTO_OK

## Evidence
- (append-only: command → observed result)
- `cargo test -p conduit-runtime --locked --lib toml_watcher` → 7 passed (macOS, 3 runs; Linux Docker, 1 run)
- clippy exit 0; `cargo test --workspace --locked` → 683 passed; PURE_RUST_CRYPTO_OK; RELEASE_CONFIG_OK; tray check exit 0; `npm run check` 0; `npm test` 0; `src-tauri/ui` unchanged
