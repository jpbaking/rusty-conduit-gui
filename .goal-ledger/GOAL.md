# GOAL — GUI: ssh parent-death guard on macOS and owner-only Windows pipes and runtime directories (F-01, F-02)

## Goal
- Goal ID: 20261130-gui-orphan-guard-and-pipe-acls
- Outcome: In `conduit-openssh`, the main `ssh` child dies with the GUI on macOS (as it already does on Linux and Windows, now proven by tests), and on Windows the per-Tunnel agent pipe and runtime directory grant access only to the current user.
- Done when: the kill-the-parent tests in `crates/conduit-openssh/src/orphan.rs` pass on macOS, Linux, and Windows; the Windows security-descriptor tests (agent pipe, runtime directory, and a file inside it each carry a protected DACL whose only ACE is the current user's SID) pass on Windows; `cargo clippy -p conduit-openssh --target x86_64-pc-windows-gnu` is clean; and the Full verification command passes on macOS.
- Goal status: awaiting-acceptance
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0003

## Execution
- Execution mode: delegated
- Planner tier: Claude Fable 5 on the macOS development machine (plans, writes phases 1–2, reviews, accepts)
- Executor tier: an agent on the user's Windows host (runs phase-0003 only)
- Full verification: cargo clippy --workspace --all-targets --locked -- -D warnings && cargo clippy -p conduit-openssh --all-targets --locked --target x86_64-pc-windows-gnu -- -D warnings && cargo test --workspace --locked && python3 scripts/check-pure-rust-crypto.py && uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py && RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked && CONDUIT_IPC_FIXTURES_DIR="$PWD/src-tauri/ui/src/lib" cargo test -p rusty-conduit-gui --lib --locked commands::tests::every_ && (cd src-tauri/ui && npm run check && npm test && npm run build) && git diff --exit-code -- src-tauri/ui/dist

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261130-gui-orphan-guard-and-pipe-acls
- Baseline commit: 51dd1f012e562da5c62817fd45b58495072c06ee
- Starting upstream at start: origin/main@51dd1f012e562da5c62817fd45b58495072c06ee
- Work upstream at start: none

## Phases
- [done] phase-0001 — macOS fork watchdog for the main ssh and kill-the-parent tests
- [done] phase-0002 — Windows owner-only DACLs and the Job Object kill test, compile-checked from macOS
- [done] phase-0003 — Run and fix on Windows

## Handoff
- Current position: Gate D passed; awaiting user acceptance
- Next role: planner
- Next action: user accepts; then complete the ledger. The branch is pushed (PR #1), so integrate with a squash merge rather than rewriting the branch
- Last verified evidence: on the Windows host, `conduit-openssh` clippy and tests passed, the Job Object kill test passed 5 times, and the pipe, runtime dir and file DACLs read back owner-only for the `whoami /user` SID, with no code changes (2026-11-30)
- Blockers: none

## Review
- Reviewed by: planner (Claude Fable 5), 2026-11-30
- Verification result: Full verification passed on macOS (GUI gate exit 0, 667 Rust tests passed, Windows clippy for conduit-openssh clean). PR #1 CI green on ubuntu-22.04, macos-latest, windows-latest after fix-up d8548c1. Windows host (phase-0003, plain local account): conduit-openssh clippy and 45 lib tests passed, kill test 5/5, pipe, runtime dir and file DACLs owner-only for the `whoami /user` SID.
- Diff reviewed: 51dd1f0..HEAD, read in full; 13 paths, all inside a phase's Scope; 12 commits, all with the Goal-ID trailer, no merges or foreign commits
- Findings: no code findings. One CI round trip, already fixed in phase-0002 sub-task 6 (DACL tests compared SIDs as text; the CI runner prints as the alias `LA`). `current_user_sid()` runs once per pipe instance, a cheap token query per accepted agent connection, accepted as is.

## Log
- created ledger with 3 phases. Survey: Windows already guards both `ssh` processes with per-child Job Objects (`orphan::JobGuard`) and macOS guards only the hop-proxy's inner `ssh` (`watch_parent` in `conduit-worker`); the main `ssh` is unguarded on macOS. `docs/OPTIMIZATION.md` in the workspace described this wrongly and is corrected after this goal
- 2026-11-30: user approved the plan, the goal branch, and pushing plus a draft PR after phase-0002 (Gates A–C)
- began phase-0001 (planner)
- closed phase-0001 (macOS watchdog for the main ssh; kill test passes on macOS and Linux, fails without the guard)
- began phase-0002 (planner)
- closed phase-0002 (owner-only Windows DACLs and the Job Object kill test; compile-checked for x86_64-pc-windows-gnu)
- delegated phase-0003 to a Windows-host executor
- phase-0003 taken back before it started; phase-0002 reopened: Windows CI showed correct DACLs, but the tests compared SIDs as text and the runner account prints as the alias `LA`
- closed phase-0002 again after the fix-up; PR #1 CI green on all platforms
- re-delegated phase-0003 to the Windows-host executor
- began phase-0003 (executor, Windows host)
- closed phase-0003 (every Verify command passed on Windows; no fix-up needed)
- planner fetched phase-0003 (0bf7ac4, 4072bde), checked its Evidence, ran Gate D: passed; awaiting acceptance
