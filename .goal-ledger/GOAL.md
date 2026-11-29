# GOAL — Adopt rusty-conduit-engine v0.8.0

## Goal
- Goal ID: 20261129-adopt-engine-v0-8-0
- Outcome: rusty-conduit-gui builds on rusty-conduit-engine `v0.8.0` (tag), adopting the engine `ReverseProxy` behind `crates/conduit-runtime/src/reverse.rs`, default-then-assign construction of the now `#[non_exhaustive]` engine option structs, and the one-argument `EngineHandlers::with_mitm`, with no user-visible change.
- Done when: the Full verification command exits 0; `Cargo.toml` pins `tag = "v0.8.0"` and no file names `v0.7.0` as the engine tag; every phase `## Verify` passes.
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0002

## Execution
- Execution mode: delegated
- Planner tier: Claude Code (Fable 5)
- Executor tier: opencode Ornith apex (`remote-lm/ornith-1.5-35b-a3b-apex-mtp`) via the herdr-subagent skill
- Full verification: cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked && python3 scripts/check-pure-rust-crypto.py && uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py && RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked && CONDUIT_IPC_FIXTURES_DIR="$PWD/src-tauri/ui/src/lib" cargo test -p rusty-conduit-gui --lib --locked commands::tests::every_ && (cd src-tauri/ui && npm run check && npm test && npm run build) && git diff --exit-code -- src-tauri/ui/dist

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261129-adopt-engine-v0-8-0
- Baseline commit: 171db3c0e398786f0965243167b6ca47ff48e193
- Starting upstream at start: origin/main@171db3c0e398786f0965243167b6ca47ff48e193
- Work upstream at start: none

## Phases
- [done] phase-0001 — Adopt engine v0.8.0
- [done] phase-0002 — Help-output and workspace consistency check

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Gate D Full verification exit 0 (663 Rust + 103 UI tests passed); workspace check OK
- Blockers: none

## Review
- Reviewed by: planner, Claude Code (Fable 5), 2026-11-29
- Verification result: pass — Full verification exit 0 (663 Rust + 103 UI tests passed, 0 failed); help outputs byte-identical to main (CLIs) / About view names v0.8.0 (GUI); scripts/check-workspace.py OK
- Diff reviewed: baseline..HEAD read in full: the saved consumer patch exactly (git apply -R --check), engine pin(s), engine-only Cargo.lock entry, the doc edits named in phase-0001 (GUI: plus the rebuilt src-tauri/ui/dist); all within phase-0001 Scope: In
- Findings: none open (plan defects found and fixed during execution: the Verify grep matched the ledger itself; a lock-edge re-resolution in rusty-conduit-switch was restored)

## Log
- created ledger with 2 phases from the engine goal's consumer patch (/tmp/rce-v080-consumer-patches/rusty-conduit-gui.patch); plan approved by the user 2026-11-29 ("start the consumer goals: yes please" after the engine v0.8.0 release)
- planner fixed the phase-0001 Verify grep to exclude .goal-ledger and added the lock-edge guidance (both found by the CLI goals); execution started; phase-0001 delegated to opencode Ornith (herdr sub-adopt)
- phase-0001 executor: all 7 sub-tasks done; every `## Verify` command exits 0 (clippy, test, crypto/release checks, tauri tray check, ipc fixtures, npm check/test/build, no v0.7.0 engine tag, tag v0.8.0 count==1); Cargo.lock refreshed to engine v0.8.0 with re-pointed windows-sys edges restored; phase set done, GOAL.md updated (Last completed phase: phase-0001)
- Gate D passed (planner); goal awaiting user acceptance
- 2026-11-29 user accepted the result and chose a squash merge into main and a push; ledger completed
