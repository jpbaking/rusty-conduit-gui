# phase-0007 — Full gate and mock-mode UI check

- Status: done
- Owner: planner
- Depends on: phase-0001, phase-0002, phase-0003, phase-0004, phase-0005, phase-0006
- Goal: The whole goal passes the Full verification command, and the log drawer and runtime poll behave correctly in the running UI (mock mode), before Gate D.
- Done when: the `## Verify` block exits 0 and the manual checks below are recorded in `## Evidence` with what was observed.
- Pattern to follow: the manual UI method in the workspace `HANDOVER.md` operational notes (headless Chrome `--remote-debugging-port=9333` + a Node CDP script against `npx vite --port 5199`; read text with `textContent`).

## Context
- Executors verified each phase in isolation; this phase checks the combination and the two behaviors no unit test covers: the log drawer's delta merge in a real Svelte render, and the poll no longer reloading lists.
- Mock mode (`npm run dev`) serves `src/lib/mock.ts`; its `get_runtime_snapshots` returns a constant revision, so the lists must not reload on poll.
- This phase may fix small defects found here (one-line or test-only) and log them; anything larger becomes a new numbered remediation phase.

## Scope
- In: any path already in scope of phases 0001–0006 (fixes only), `.goal-ledger/**`
- Out: `crates/conduit-ssh/src/nested.rs`, `crates/conduit-runtime/src/forward_dialer.rs`, `crates/conduit-openssh/**`, `.github/workflows/release.yml`

## Sub-tasks
1. [done] Run the Full verification command from `GOAL.md` from the repo root — done when: it exits 0; record the per-step results in `## Evidence`.
2. [done] Mock-mode log drawer: serve `npx vite --port 5199` from `src-tauri/ui`, open a Proxy, open the log drawer, and with a CDP script read the row count and the access-row keys' text 3 times, 1.5 s apart — done when: the row count is the same on all 3 reads (no duplicated deltas), access rows are present, and the browser console has no errors.
3. [done] Mock-mode poll: in the same session, record the IPC commands the store issues over 6 s (wrap `window.__mockLog` or count `mockInvoke` calls via a CDP `Runtime.evaluate` patch) — done when: only `get_runtime_snapshots` repeats every ~2 s, and `list_proxies` / `list_tunnels` are not called by the poll.
4. [done] Doc consistency: `git grep -n -i -E "REFRESH_INTERVAL|every 2 s|get_state_summary|subscribe\(\)" -- '*.md' ':!.goal-ledger'` — done when: no line describes the old polling or live-log subscription; fix any that do.

## Verify
```sh
cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked && python3 scripts/check-pure-rust-crypto.py && uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py && RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked && CONDUIT_IPC_FIXTURES_DIR="$PWD/src-tauri/ui/src/lib" cargo test -p rusty-conduit-gui --lib --locked commands::tests::every_ && (cd src-tauri/ui && npm run check && npm test && npm run build) && git diff --exit-code -- src-tauri/ui/dist
```
- manual: sub-tasks 2 and 3 observations recorded in `## Evidence`.

## Escalate when
- The Full verification fails in a way a one-line fix does not resolve → add a numbered remediation phase and log why.
- The log drawer duplicates or drops rows across polls → reopen phase-0001 with a fix-up sub-task.
- The poll still calls `list_proxies` / `list_tunnels` every tick → reopen phase-0003 with a fix-up sub-task.

## Log
- (append-only, one line per event)
- began phase (planner)
- sub-tasks 1-4 done; no defects found, no fixes needed

## Evidence
- (append-only: command → observed result)
- Full verification (run at a9f5740 on a clean tree, before this phase's ledger-only begin commit) → exit 0: clippy clean; cargo test --workspace 25/25 result lines ok; PURE_RUST_CRYPTO_OK; RELEASE_CONFIG_OK; tray cfg check OK; fixture tests 3 passed and wrote core/v2/u4; npm check 0 errors over 204 files; npm test 103/103; build OK; dist unchanged
- mock UI (node /tmp/rcg-4b-prompts/ui-check.mjs against npx vite --port 5199, headless Chrome on 9333, recording __TAURI_INTERNALS__ forwarding to src/lib/mock.ts) → drawer "▾ Logs: Work" read 3 times 1.5 s apart: 14 rendered rows, spacer 900px (45 rows), 5 access rows each time (no duplicated deltas); console errors: none
- mock poll over 6 s → get_runtime_snapshots 3, get_proxy_logs 6, get_proxy_access_records 6; no list_proxies, list_tunnels, or get_state_summary calls
- doc grep `git grep -n -i -E "REFRESH_INTERVAL|every 2 s|get_state_summary|subscribe\(\)" -- '*.md' ':!.goal-ledger'` → no matches; broader `poll|live log|broadcast` sweep → only the unrelated External TOML polling fallback line
