# GOAL — Optimization roadmap Phase 4b: GUI IPC deltas, event-driven polling, SSH relay bounds, typed IPC contract

## Goal
- Goal ID: 20261129-gui-ipc-runtime
- Outcome: The rusty-conduit-gui log drawer fetches only new log lines and access records (keyed by a stable `seq`); the tray rebuilds its menu only when config, vault, or runtime state changes; the Manage Window's 2 s poll moves runtime snapshots only and reloads profiles only when a config revision changes; SSH `-R`/`-L` relays have a concurrency cap and connect timeout, and a disconnected russh dialer reports `DialError::NotConnected`; and every IPC command has a TypeScript result type checked against the Rust registry and against real IPC responses in CI (`P-13`, `P-14`, `P-15`, `M-04`).
- Done when: the Full verification command exits 0; `git grep -n broadcast crates/conduit-runtime/src/logs.rs` prints nothing; `git grep -n -F 'a${record.ts_ms}' src-tauri/ui/src` prints nothing; `git grep -n getStateSummary src-tauri/ui/src/lib/stores.svelte.ts` prints nothing; `cargo test -p rusty-conduit-gui --lib --locked ipc_command_map` passes; `.github/workflows/ci.yml` runs the IPC fixture type check on Linux; every phase `## Verify` passes; the phase-0007 mock-mode UI check is recorded.
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0007

## Execution
- Execution mode: delegated
- Planner tier: Claude Code (Fable 5)
- Executor tier: opencode remote-lm/ornith-1.5-35b-a3b-apex-mtp (Ornith apex) via the herdr-subagent skill, coached: the planner pre-verifies each phase in a scratch worktree, hands verbatim code or a patch, one sub-task per turn, and reviews every turn
- Full verification: cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked && python3 scripts/check-pure-rust-crypto.py && uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py && RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked && CONDUIT_IPC_FIXTURES_DIR="$PWD/src-tauri/ui/src/lib" cargo test -p rusty-conduit-gui --lib --locked commands::tests::every_ && (cd src-tauri/ui && npm run check && npm test && npm run build) && git diff --exit-code -- src-tauri/ui/dist

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261129-gui-ipc-runtime
- Baseline commit: b61119248c357e019940c001da9de7d6b4951c22
- Starting upstream at start: origin/main@b61119248c357e019940c001da9de7d6b4951c22
- Work upstream at start: none

## Phases
- [done] phase-0001 — Cursor-based log and access-record deltas (P-13)
- [done] phase-0002 — Change revision in the controller and an event-driven tray bridge (P-14, part 1)
- [done] phase-0003 — get_runtime_snapshots and a revision-driven UI poll (P-14, part 2)
- [done] phase-0004 — Bound SSH forward relays and type the russh not-connected error (P-15)
- [done] phase-0005 — Typed TypeScript command map and a Rust key-parity test (M-04, part 1)
- [done] phase-0006 — IPC response fixtures type-checked by svelte-check in CI (M-04, part 2)
- [done] phase-0007 — Full gate and mock-mode UI check

## Handoff
- Current position: completed; accepted by the user and squash-merged into main
- Next role: planner
- Next action: none
- Last verified evidence: Gate D: Full verification exit 0 at a9f5740 on a clean tree; full diff b611192..HEAD reviewed; validator clean
- Blockers: none

## Review
- Reviewed by: Claude Code (Fable 5), planner tier
- Verification result: Full verification exit 0 at a9f5740 on a clean tree (clippy -D warnings clean; cargo test --workspace 25/25 result lines ok; PURE_RUST_CRYPTO_OK; RELEASE_CONFIG_OK; tray cfg check OK; IPC fixtures core/v2/u4 written and npm check 0 errors over 204 files; npm test 103/103; build OK; dist unchanged); later commits are ledger-only
- Diff reviewed: b61119248c357e019940c001da9de7d6b4951c22..HEAD read in full (29 non-ledger files, 770+/268-); every changed path is inside a phase's Scope In; every commit carries Goal-ID 20261129-gui-ipc-runtime; no merge commits; each executor close commit is byte-identical to the planner's pre-verified scratch commit outside .goal-ledger
- Findings: none blocking. Checked that the event-only tray redraw has no gap (overrides emit ProxyEvent::OverrideChanged, runtime transitions emit StateChanged, config and vault changes bump the revision). Behavior notes for the user: a UI save that is not followed by refresh()/refreshV2() now causes one extra full refresh() on the next poll; vault lock/unlock also triggers a list reload; get_state_summary stays registered but has no UI caller; executor process notes (wrong starting directory, one amend of its own unpushed close commit) are in the Log

## Log
- created ledger with 7 phases (drafted in /tmp/rcg-phase4b-draft because the completed 4a ledger 20261129-retire-v1-runtime stays in .goal-ledger/ until Gate A)
- decisions carried from the 2026-11-29 handover: P-15 drops the NestedTransport bound (a bounded writer deadlocks the hop chain), the TunnelForwardDialer pre-resolve (would make Tunnel edits stale), and the Socks5Dialer cache; M-04 uses a typed TS command map plus Rust key-parity test and satisfies-checked IPC fixtures, no specta/ts-rs; P-13 must not re-add a session branch (4a removed the session IPC)
- planner decisions made while drafting: P-14 uses one tokio watch::Sender<u64> revision bumped by every config save and vault state change; the tray keeps its 2 s tick only to recheck host availability and rebuilds the menu only when marked dirty; get_state_summary stays registered (no UI caller after phase-0003); IPC fixtures are written only when CONDUIT_IPC_FIXTURES_DIR is set, are gitignored, and are checked in the Linux Rust CI job because the frontend job has no Rust toolchain; unit-returning commands stay `void` in the map and null responses are left out of fixtures
- 2026-11-29 Gate A approved by the user; Gate B: created goal/20261129-gui-ipc-runtime from main at b611192 (clean tree); replaced the completed 4a ledger (20261129-retire-v1-runtime, kept in Git history); Gate C: execution started
- 2026-11-29 phase-0001 pre-verified by the planner in a scratch worktree and rewritten to apply /tmp/rcg-4b-patches/phase-0001.patch per sub-task; delegated to opencode Ornith apex via herdr-subagent
- executor (opencode Ornith apex): phase-0001 done — 7 sub-tasks applied /tmp/rcg-4b-patches/phase-0001.patch per-file via git apply --include; clippy clean; workspace tests 0 failed; npm check/test/build exit 0; dist rebuilt and staged; Verify all pass; closed (commit pending)
- 2026-11-29 phase-0001 accepted by the planner (re-ran Verify; code matches the pre-verified patch). Executor notes: its shell started in the parent workspace and read the workspace ledger until told to cd into the project root; it amended its own unpushed close commit (contract says never amend; harmless here, not repeated); its log lines landed above the planner's note rather than after it
- 2026-11-29 phases 0002-0006 pre-verified by the planner in the scratch worktree and rewritten to apply /tmp/rcg-4b-patches/phase-NNNN.patch per sub-task; phase-0006 now checks each fixture with its own `satisfies CommandResults["<cmd>"]` because a single `satisfies CommandFixture[]` only checked against the union of all result types
- executor (opencode Ornith apex): phase-0002 done — 5 sub-tasks applied /tmp/rcg-4b-patches/phase-0002.patch per-file via git apply --include; bump_revision count 7; cargo check/check/test/clippy all exit 0; tray_bridge 16/0 incl. new vault-lock redraw test; Verify all pass; closed (commit pending)
- executor (opencode Ornith apex): phase-0003 done — 5 sub-tasks applied /tmp/rcg-4b-patches/phase-0003.patch per-file via git apply --include; get_runtime_snapshots command+controller+frontend; cargo check/test/clippy all exit 0; npm check/test/build exit 0; getStateSummary grep empty; dist rebuilt and staged; Verify all pass; closed (commit pending)
- 2026-11-29 phase-0002 accepted by the planner: phase-0002 at 9bc4214: code identical to the pre-verified scratch commit; clippy clean; cargo test -p rusty-conduit-gui 168+6 ok; tray cfg check OK; rule_count grep empty
- 2026-11-29 phase-0003 accepted by the planner: phase-0003 at 0641f53: code identical to the pre-verified scratch commit (incl. dist); clippy clean; cargo test -p rusty-conduit-gui 168+6 ok; npm check 0/0, test 103/103, build leaves dist unchanged; getStateSummary grep empty
- executor (opencode Ornith apex): phase-0004 done — 4 sub-tasks applied /tmp/rcg-4b-patches/phase-0004.patch per-file via git apply --include; typed DialError::NotConnected (dialer.rs), reverse relay cap+timeout (reverse.rs), local forward cap (port_forward.rs); cargo check/clippy exit 0; conduit-ssh 76/0, conduit-runtime 113/0 incl. disconnected_dialer_error_is_typed_not_connected; Verify all pass; closed (commit pending)
- 2026-11-29 phase-0004 accepted by the planner: phase-0004 at a511764: code identical to the pre-verified scratch commit; clippy clean; cargo test -p conduit-ssh and -p conduit-runtime all ok
- executor (opencode Ornith apex): phase-0005 done — 5 sub-tasks applied /tmp/rcg-4b-patches/phase-0005.patch per-file via git apply --include; new commands.ts map + CommandName; api.ts call typed by CommandResults (call<[ count=1); Rust ipc_command_map parity test 1/0; DOX.md 3 additions; cargo/clippy/npm all exit 0; Verify all pass; closed (commit pending)
- 2026-11-29 phase-0005 accepted by the planner: phase-0005 at 737f991: code identical to the pre-verified scratch commit; clippy clean; ipc_command_map test ok; npm check 0/0, test 103/103, dist unchanged; one call< generic left in api.ts
- executor (opencode Ornith apex): phase-0006 done — 5 sub-tasks applied /tmp/rcg-4b-patches/phase-0006.patch per-file via git apply --include; .gitignore entry, commands.rs fixture writer (3 files written under CONDUIT_IPC_FIXTURES_DIR), npm check 0 err, ci.yml YAML+validate-release-config OK, DOX.md 2 lines; all 8 Verify commands exit 0; dist unchanged; closed (commit pending)
- 2026-11-29 phase-0006 accepted by the planner: phase-0006 at a9f5740: code identical to the pre-verified scratch commit; Full verification exit 0 on a clean tree (clippy clean; cargo test --workspace 25/25 ok; PURE_RUST_CRYPTO_OK; RELEASE_CONFIG_OK; tray cfg check OK; IPC fixtures written for core/v2/u4 and npm check 0 errors over 204 files; npm test 103/103; build leaves dist unchanged); fixtures git-ignored
- 2026-11-29 executor session sub-4b-p0001 (opencode Ornith apex) closed; phase-0007 begun by the planner
- 2026-11-29 phase-0007 done (planner); goal in review
- 2026-11-29 Gate D passed (planner); awaiting acceptance
- 2026-11-29 accepted by the user; completed and squash-merged into main (goal branch deleted; not pushed)
