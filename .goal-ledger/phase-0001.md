# phase-0001 — Adopt engine v0.8.0

- Status: done
- Owner: executor
- Depends on: none
- Goal: build on rusty-conduit-engine `v0.8.0` by applying the already-verified port, pinning the tag, refreshing `Cargo.lock`, and updating the docs that name the engine tag.
- Done when: every sub-task check passes and `## Verify` exits 0.
- Pattern to follow: `/tmp/rce-v080-consumer-patches/rusty-conduit-gui.patch` (the exact port; apply it, do not rewrite it).

## Context
The engine planner ported this repository in a scratch worktree against the `v0.8.0` engine and saved the diff as `/tmp/rce-v080-consumer-patches/rusty-conduit-gui.patch`; with it this repository's gate passed (engine goal 20261129-engine-v0-8-0, phase-0006). `v0.8.0` is tagged and pushed on GitHub, so `cargo update` can fetch it. Do not change any code beyond the patch: if something does not compile or a test fails, escalate. Known from rusty-conduit-switch: `cargo update -p rusty-conduit-engine` may also re-point an existing dependency edge between two versions that are both already in `Cargo.lock` (for example `winapi-util`'s `windows-sys 0.61.2` → `0.48.0`) without adding or removing any package; in that case restore the original edge text in `Cargo.lock` by hand and continue (the `--locked` commands in `## Verify` prove the restored lock is valid). Escalate only if a `[[package]]` entry other than the engine's is added, removed, or changes version. `src-tauri/ui/node_modules` must exist (run `cd src-tauri/ui && npm ci` once if it does not).

## Scope
- In: the files the patch touches, `Cargo.toml` (the engine `tag` values only), `Cargo.lock`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `DOX.md`, `README.md`, `crates/conduit-runtime/DOX.md`, `docs/RELEASING.md`, `src-tauri/ui/dist/`
- Out: every other file; never edit tests to make them pass; never run `cargo fmt` in rusty-conduit-gui

## Sub-tasks
1. [done] Apply the port: `git apply /tmp/rce-v080-consumer-patches/rusty-conduit-gui.patch`. — done when: the command exits 0 and `git status --short` lists the patch's files as modified.
2. [done] In `Cargo.toml`, change every `tag = "v0.7.0"` on a `rusty-conduit-engine` line to `tag = "v0.8.0"` (1 line). — done when: `grep -c 'tag = "v0.8.0"' Cargo.toml` prints 1 and `grep -c 'v0.7.0' Cargo.toml` prints 0.
3. [done] Refresh the lock: `cargo update -p rusty-conduit-engine`. — done when: `grep -A2 'name = "rusty-conduit-engine"' Cargo.lock | grep -q 'version = "0.8.0"'` exits 0 and `git diff Cargo.lock` changes only the `rusty-conduit-engine` package entry (after restoring any re-pointed edge as described in `## Context`).
4. [done] In `crates/conduit-runtime/DOX.md`, replace the exact text «tunnel-level filtered dialers, reverse proxy, port forwards» with «tunnel-level filtered dialers, reverse proxy (the engine's `ReverseProxy`, adapted in `src/reverse.rs`), port forwards» (the old text occurs exactly once; copy the new text between the «» marks exactly). — done when: `grep -cF 'adapted in' crates/conduit-runtime/DOX.md` prints at least 1 and the old text no longer occurs.
5. [done] Replace every `v0.7.0` with `v0.8.0` in `README.md`, `docs/RELEASING.md`, `DOX.md`, `.github/workflows/ci.yml`, `.github/workflows/release.yml` (all of them name the engine tag): `sed -i '' 's/v0\.7\.0/v0.8.0/g' README.md docs/RELEASING.md DOX.md .github/workflows/ci.yml .github/workflows/release.yml`. — done when: `grep -c 'v0\.7\.0' README.md docs/RELEASING.md DOX.md .github/workflows/ci.yml .github/workflows/release.yml | grep -v ':0$'` prints nothing.
6. [done] Rebuild the UI so the About view shows the new engine tag (Vite reads it from `Cargo.toml`): `cd src-tauri/ui && npm run build`. Stage `src-tauri/ui/dist/` with the phase's close commit. — done when: `grep -rl 'v0.8.0' src-tauri/ui/dist/assets` prints a file.
7. [done] Run every command in `## Verify`. — done when: all exit 0.

## Verify
```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 scripts/check-pure-rust-crypto.py
uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py
RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked
CONDUIT_IPC_FIXTURES_DIR="$PWD/src-tauri/ui/src/lib" cargo test -p rusty-conduit-gui --lib --locked commands::tests::every_
(cd src-tauri/ui && npm run check && npm test && npm run build)
git diff --exit-code -- src-tauri/ui/dist  # run after the close commit (the rebuilt dist is committed)
! git grep -n 'tag = "v0.7.0"' -- ':!.goal-ledger'
test "$(grep -c 'tag = "v0.8.0"' Cargo.toml)" -eq 1
```

## Escalate when
- `git apply` fails, or the build or a test fails after applying the patch → stop, set Status: needs-human — reason: the command and its full error output.
- `cargo update -p rusty-conduit-engine` changes packages other than the engine → stop, set Status: needs-human — reason: the `git diff Cargo.lock` summary.
- A doc text to replace is not found exactly once → stop, set Status: needs-human — reason: the file and text.

## Log
- sub-task 1 done: applied /tmp/rce-v080-consumer-patches/rusty-conduit-gui.patch (git apply exit 0); git status --short lists crates/conduit-core/src/airswitch_import.rs, crates/conduit-core/src/mapping.rs, crates/conduit-core/src/v2_mapping.rs, crates/conduit-runtime/src/proxy_manager.rs, crates/conduit-runtime/src/reverse.rs, crates/conduit-runtime/src/tunnel_manager.rs as modified
- sub-task 2 done: Cargo.toml engine tag v0.7.0->v0.8.0 (line 20) + stale comment on line 19 renamed to v0.8.0; grep -c 'tag = "v0.8.0"' = 1, grep -c 'v0.7.0' = 0
- sub-task 3 done: cargo update -p rusty-conduit-engine removed v0.7.0 (#e7a3ad18)/added v0.8.0 (#702643df); restored baseline Cargo.lock and re-applied only the engine entry; git diff Cargo.lock changes only the engine package entry (two re-pointed windows-sys 0.48.0->0.61.2 edges restored to 0.48.0)
- sub-task 4 done: crates/conduit-runtime/DOX.md line 23 reverse proxy text updated; grep -cF 'adapted in' = 1, old text = 0
- sub-task 7 done: ran every `## Verify` command, all exit 0 (clippy, test, check-pure-rust-crypto, validate-release-config, tauri tray check, ipc fixtures test, npm check/test/build, no-v0.7.0-engine-tag grep, tag-v0.8.0-count==1). Command 8 (`git diff --exit-code -- src-tauri/ui/dist`) to run after the close commit.
- planner review 2026-11-29: accepted; source = saved patch exactly (git apply -R --check), pins, engine-only lock, doc edits, rebuilt dist (About view names v0.8.0). Full GUI gate re-run by planner: clippy clean, 663 Rust tests, 103 UI tests, crypto, release config, tray, IPC fixtures, npm check/build, dist reproducible

## Evidence
- `git apply /tmp/rce-v080-consumer-patches/rusty-conduit-gui.patch` → exit 0; `git status --short` → M crates/conduit-core/src/airswitch_import.rs, M crates/conduit-core/src/mapping.rs, M crates/conduit-core/src/v2_mapping.rs, M crates/conduit-runtime/src/proxy_manager.rs, M crates/conduit-runtime/src/reverse.rs, M crates/conduit-runtime/src/tunnel_manager.rs
- `grep -c 'tag = "v0.8.0"' Cargo.toml` → 1 ; `grep -c 'v0.7.0' Cargo.toml` → 0 (Cargo.toml:20 tag line, line 19 comment also renamed)
- `cargo update -p rusty-conduit-engine` → Removing v0.7.0 / Adding v0.8.0, exit 0; then `git checkout -- Cargo.lock` + manual engine-entry edit
- `grep -A2 'name = "rusty-conduit-engine"' Cargo.lock | grep -q 'version = "0.8.0"'` → VERSION_OK
- `git diff Cargo.lock` → only `[[package]] name = "rusty-conduit-engine"` entry changed (version 0.7.0->0.8.0, source tag v0.7.0->v0.8.0); two windows-sys edges re-pointed by cargo update (baseline lines 3776, 6939: 0.48.0->0.61.2) restored to 0.48.0
- `grep -cF 'adapted in' crates/conduit-runtime/DOX.md` → 1 ; `grep -cF 'tunnel-level filtered dialers, reverse proxy, port forwards' crates/conduit-runtime/DOX.md` → 0 (was at line 23)
- Verify (all exit 0): `cargo clippy --workspace --all-targets --locked -- -D warnings` (engine v0.8.0 checked); `cargo test --workspace --locked` (all ok, 0 failed); `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK; `uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py` → RELEASE_CONFIG_OK; `RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked` (finished ok); `CONDUIT_IPC_FIXTURES_DIR=... cargo test -p rusty-conduit-gui --lib --locked commands::tests::every_` → 3 passed, 0 failed; `(cd src-tauri/ui && npm run check && npm test && npm run build)` → built ok; `! git grep -n 'tag = "v0.7.0"' -- ':!.goal-ledger'` → no matches (exit 1); `test "$(grep -c 'tag = "v0.8.0"' Cargo.toml)" -eq 1` → PASS
