# phase-0001 — Cursor-based log and access-record deltas (P-13)

- Status: done
- Owner: executor
- Depends on: none
- Goal: The log drawer fetches only lines and access records newer than what it already holds, keys access rows by a stable `seq`, and the runtime drops the unused live-log broadcast channel and stops lower-casing every log line in `redact()`.
- Done when: the `## Verify` block exits 0; `git grep -n broadcast crates/conduit-runtime/src/logs.rs` prints nothing; `git grep -n -F 'a${record.ts_ms}' src-tauri/ui/src` prints nothing.
- Pattern to follow: `crates/conduit-runtime/src/logs.rs:38` `struct Ring { lines, next_seq }` — copy that `seq` scheme into `AccessRecordBuffer`.

## Context
- Every Proxy/Tunnel keeps one `LogRingBuffer` and one `AccessRecordBuffer` for its whole lifetime (created in `upsert_proxy`, not per run), so a `seq` counter that is never reset — not even by `clear()` — is unique per buffer for the app's lifetime. The UI resets its cursor on clear and on target change.
- Delta semantics (decided): `since_seq: Option<u64>` returns only entries with `seq > since_seq` (all when `None`); `limit` then keeps the newest `limit` of those. Tauri maps the Rust arg `since_seq` to the JS key `sinceSeq`; a missing key is `None`, so old callers keep working.
- `LogRingBuffer::subscribe` and its `broadcast::Sender` have no caller outside `logs.rs` tests. Remove them.
- `redact()` must keep its exact output for every input. Replace the `to_ascii_lowercase()` copy with byte-wise `eq_ignore_ascii_case`, and return early when the line has no `=` or `:` (every secret form needs one).
- The v1 session branch was removed from `LogDrawer.svelte` by the previous goal; do not add any session code. The UI keeps at most 2,000 lines and 2,000 records per target (the runtime's `DEFAULT_LOG_CAPACITY`). Never run `cargo fmt` in this repository.

- The planner pre-verified this phase in a scratch worktree (clippy clean, workspace tests and the UI gates passed). The exact change is `/tmp/rcg-4b-patches/phase-0001.patch`, made against baseline `b611192`. Each sub-task applies part of it with `git apply --include=<path>`; never hand-edit those files instead. If the patch file is missing or `git apply` reports an error, escalate.

## Scope
- In: `crates/conduit-runtime/src/logs.rs`, `crates/conduit-runtime/src/proxy_manager.rs` (only `AccessRecordBuffer` and its tests), `src-tauri/src/controller/proxies.rs`, `src-tauri/src/controller/tunnels.rs`, `src-tauri/src/commands.rs` (only `get_proxy_logs`, `get_proxy_access_records`, `get_tunnel_logs` and their IPC test calls), `src-tauri/tests/secret_leak_scan.rs` (only call-site arity), `src-tauri/ui/src/lib/api.ts`, `src-tauri/ui/src/lib/types.ts` (only `AccessRecordView`), `src-tauri/ui/src/lib/mock.ts`, `src-tauri/ui/src/lib/format.ts`, `src-tauri/ui/src/lib/format.test.ts`, `src-tauri/ui/src/lib/components/LogDrawer.svelte`, `src-tauri/ui/dist/**` (rebuilt output), `crates/conduit-runtime/DOX.md` and `src-tauri/ui/DOX.md` (only lines that describe log fetching or the live subscription)
- Out: `crates/conduit-runtime/src/tunnel_manager.rs`, `src-tauri/ui/src/lib/stores.svelte.ts`, `src-tauri/src/tray_bridge.rs`, every other file

## Sub-tasks
1. [done] `logs.rs` (broadcast channel removed, `query_since`, two new tests, `redact` fast path): run `git apply --include=crates/conduit-runtime/src/logs.rs /tmp/rcg-4b-patches/phase-0001.patch` — done when: `cargo test -p conduit-runtime --locked logs::` passes.
2. [done] Confirm the `redact` fast path from sub-task 1: `git grep -n to_ascii_lowercase crates/conduit-runtime/src/logs.rs` prints nothing and every existing redact test is unchanged (`git diff -U0 crates/conduit-runtime/src/logs.rs` shows no `-` line inside `logs_redact_*` tests) — done when: `cargo test -p conduit-runtime --locked logs_redact` passes.
3. [done] `AccessRecordBuffer` with a never-reset `seq` and `query_since`, plus test `access_records_seq_survives_clear`: run `git apply --include=crates/conduit-runtime/src/proxy_manager.rs /tmp/rcg-4b-patches/phase-0001.patch` — done when: `cargo test -p conduit-runtime --locked access_records` passes.
4. [done] Backend IPC (`since_seq` parameter on the three controller methods and commands, `seq` on `AccessRecordView`, call sites, one new IPC assertion): run `git apply --include=src-tauri/src/controller/proxies.rs --include=src-tauri/src/controller/tunnels.rs --include=src-tauri/src/commands.rs --include=src-tauri/tests/secret_leak_scan.rs /tmp/rcg-4b-patches/phase-0001.patch` — done when: `cargo test -p rusty-conduit-gui --locked` passes.
5. [done] Frontend API/types/mock/helper (`sinceSeq` parameter, `seq` on `AccessRecordView`, mock filtering, `appendBounded` and its test): run `git apply --include=src-tauri/ui/src/lib/types.ts --include=src-tauri/ui/src/lib/api.ts --include=src-tauri/ui/src/lib/mock.ts --include=src-tauri/ui/src/lib/format.ts --include=src-tauri/ui/src/lib/format.test.ts /tmp/rcg-4b-patches/phase-0001.patch` — done when: `(cd src-tauri/ui && npm run check && npm test)` exits 0.
6. [done] `LogDrawer.svelte` (cursors, delta merge with `appendBounded`, access rows keyed by `` `a${record.seq}` ``): run `git apply --include=src-tauri/ui/src/lib/components/LogDrawer.svelte /tmp/rcg-4b-patches/phase-0001.patch`, then `(cd src-tauri/ui && npm run build)` — done when: `(cd src-tauri/ui && npm run check && npm test && npm run build)` exits 0 and `git status --short src-tauri/ui/dist` shows the rebuilt output (stage all of `src-tauri/ui/dist`, including deleted and new asset files).
7. [done] Docs: run `git grep -n -i -E "subscribe|broadcast|live log|poll" -- crates/conduit-runtime/DOX.md src-tauri/ui/DOX.md`; the planner checked that its only hit (the External TOML polling fallback in `crates/conduit-runtime/DOX.md`) is unrelated, so log "no doc change needed" — done when: the grep output matches that single line.

## Verify
```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p rusty-conduit-gui --test secret_leak_scan --locked
(cd src-tauri/ui && npm run check && npm test && npm run build)
test -z "$(git grep -n broadcast crates/conduit-runtime/src/logs.rs)"
test -z "$(git grep -n -F 'a${record.ts_ms}' src-tauri/ui/src)"
```

## Escalate when
- Any existing `logs_redact*` test fails after sub-task 2 → stop, set Status: needs-human — reason: paste the failing input and output; do not change the test.
- A call site of the changed functions exists outside `## Scope` → stop, set Status: needs-human — reason: list the `path:line`.
- `svelte-check` reports an error in a file outside `## Scope` → stop, set Status: needs-human — reason: paste the error.
- `/tmp/rcg-4b-patches/phase-0001.patch` is missing or `git apply` reports an error → stop, set Status: needs-human — reason: paste the `git apply` output; do not edit the files by hand.

## Log
- (append-only, one line per event)
- began phase (commit fef609f)
- sub-task 1: logs.rs broadcast removed, query_since, two new tests, redact fast path
- sub-task 2: confirmed redact fast path (no to_ascii_lowercase, redact tests unchanged)
- sub-task 3: AccessRecordBuffer never-reset seq + query_since, test access_records_seq_survives_clear
- sub-task 4: backend IPC since_seq on 3 controller methods + commands, seq on AccessRecordView, call sites, one new IPC assertion
- sub-task 5: frontend sinceSeq param, seq on AccessRecordView, mock filtering, appendBounded + test
- sub-task 6: LogDrawer.svelte cursors + delta merge, access rows keyed by a${record.seq}, rebuilt dist
- sub-task 7: docs grep (no doc change needed)
- planner: replaced the per-file code instructions with the pre-verified patch; differences from the drafted wording: the mock filters through one `sinceSeq(args)` helper, and `LogDrawer` reads the last element by index because the UI's TS lib target has no `Array.prototype.at`

## Evidence
- (append-only: command → observed result)
- `git apply --include=crates/conduit-runtime/src/logs.rs /tmp/rcg-4b-patches/phase-0001.patch` → applied cleanly (M crates/conduit-runtime/src/logs.rs)
- sub-task 1 done-when: `cargo test -p conduit-runtime --locked logs::` → 11 passed; 0 failed
- sub-task 2: `git grep -n to_ascii_lowercase crates/conduit-runtime/src/logs.rs` → none; `git diff -U0 ...logs.rs` no removed lines in logs_redact_* tests; `cargo test -p conduit-runtime --locked logs_redact` → 2 passed; 0 failed
- sub-task 3: `git apply --include=crates/conduit-runtime/src/proxy_manager.rs /tmp/rcg-4b-patches/phase-0001.patch` → applied cleanly; `cargo test -p conduit-runtime --locked access_records` → 1 passed; 0 failed
- sub-task 4: `git apply --include=...proxies.rs --include=...tunnels.rs --include=...commands.rs --include=...secret_leak_scan.rs /tmp/rcg-4b-patches/phase-0001.patch` → applied cleanly; `cargo test -p rusty-conduit-gui --locked` → lib 166 passed; 0 failed, secret_leak_scan 6 passed; 0 failed
- sub-task 5: `git apply --include=...types.ts --include=...api.ts --include=...mock.ts --include=...format.ts --include=...format.test.ts /tmp/rcg-4b-patches/phase-0001.patch` → applied cleanly; `(cd src-tauri/ui && npm run check && npm test)` → exit 0 (103 pass, 0 fail)
- sub-task 6: `git apply --include=src-tauri/ui/src/lib/components/LogDrawer.svelte /tmp/rcg-4b-patches/phase-0001.patch` → applied cleanly; `(cd src-tauri/ui && npm run check && npm test && npm run build)` → exit 0; `git status --short src-tauri/ui/dist` showed 2 deleted / 1 modified / 2 new assets; staged all of src-tauri/ui/dist
- sub-task 7: `git grep -n -i -E "subscribe|broadcast|live log|poll" -- crates/conduit-runtime/DOX.md src-tauri/ui/DOX.md` → single hit at crates/conduit-runtime/DOX.md:25 (External TOML polling fallback, unrelated to log fetching/live subscription) → no doc change needed
- Verify `cargo clippy --workspace --all-targets --locked -- -D warnings` → exit 0 (clean, no warnings)
- Verify `cargo test --workspace --locked` → exit 0 (all test result lines ok, 0 failed)
- Verify `cargo test -p rusty-conduit-gui --test secret_leak_scan --locked` → 6 passed; 0 failed
- Verify `(cd src-tauri/ui && npm run check && npm test && npm run build)` → exit 0
- Verify `test -z "$(git grep -n broadcast crates/conduit-runtime/src/logs.rs)"` → PASS (empty)
- Verify `test -z "$(git grep -n -F 'a${record.ts_ms}' src-tauri/ui/src)"` → PASS (empty)
