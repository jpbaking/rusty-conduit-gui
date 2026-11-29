# GOAL — Optimization roadmap Phase 4a: retire the live v1 session stack (M-03)

## Goal
- Goal ID: 20261129-retire-v1-runtime
- Outcome: rusty-conduit-gui runs only the v2 Proxy/Tunnel stack — `SessionManager`, the v1-only half of `runner.rs`, `controller/sessions.rs` session code, the v1 Tauri commands, the v1 tray entries, and the Sessions view with `SessionEditor.svelte` are gone — while saved v1 sessions (schema 1, and leftovers in schema-2 files) still migrate to Tunnels and Proxies at startup and on backup import, the end-to-end behaviors only the v1 suites covered are covered against Tunnels, and `MitmConfig.socks_block_web` is folded into the top-level `socks_block_web` with saved data preserved.
- Done when: the Full verification command exits 0; `git grep -n -E "SessionManager|SessionEditor|start_session|get_session_logs" -- crates src-tauri ':!src-tauri/ui/dist' ':!*.md'` prints nothing; `crates/conduit-runtime/tests/e2e_runtime.rs` and `openssh_e2e.rs` no longer exist and every behavior they covered has a Tunnel test (phase-0001 evidence lists the mapping); a schema-1 config and a schema-2 config that both still hold sessions load as Tunnels/Proxies (tests); the v2 `MitmConfig` has no `socks_block_web` field and an old config with `mitm.socks_block_web: true` loads with the top-level field set (test); every phase `## Verify` passes.
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0005

## Execution
- Execution mode: delegated
- Planner tier: Claude Code (Fable 5)
- Executor tier: opencode cliproxyapi/neon (reasoning effort medium) via the herdr-subagent skill; fallback opencode remote-lm/ornith-1.5-35b-a3b-apex-mtp (phases 0001–0003 used claude --model ornith --effort high or the planner)
- Full verification: cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked && python3 scripts/check-pure-rust-crypto.py && uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py && RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked && (cd src-tauri/ui && npm run check && npm test && npm run build) && git diff --exit-code -- src-tauri/ui/dist

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261129-retire-v1-runtime
- Baseline commit: ab9cb52f44bd8a5d52bb33fb30f11b15340436c4
- Starting upstream at start: origin/main@ab9cb52f44bd8a5d52bb33fb30f11b15340436c4
- Work upstream at start: none

## Phases
- [done] phase-0001 — Tunnel end-to-end coverage for what only the v1 suites test
- [done] phase-0002 — src-tauri and conduit-tray stop using the v1 stack; migrate leftover sessions
- [done] phase-0003 — Delete SessionManager and the v1 half of runner.rs from conduit-runtime
- [done] phase-0004 — Remove the Sessions view, SessionEditor, and v1 client code from the UI
- [done] phase-0005 — Fold MitmConfig.socks_block_web into the top-level field

## Handoff
- Current position: completed; accepted by the user and squash-merged into main
- Next role: planner
- Next action: none
- Last verified evidence: Gate D at 79c2e83 — Full verification exit 0 (clippy clean; cargo test 25/25 result lines ok; PURE_RUST_CRYPTO_OK; RELEASE_CONFIG_OK; tray cfg check OK; npm check 0/0, test 101/101, build OK; dist unchanged); v1 symbol grep empty; e2e_runtime.rs/openssh_e2e.rs absent
- Blockers: none

## Review
- Reviewed by: planner (Claude Opus), Gate D
- Verification result: Full verification exit 0 at 79c2e83 (clippy clean; cargo test 25/25 result lines ok; PURE_RUST_CRYPTO_OK; RELEASE_CONFIG_OK; tray cfg check OK; npm check 0/0, test 101/101, build OK; git diff --exit-code dist clean)
- Diff reviewed: ab9cb52..79c2e83 (85 files, +1835 −6102), reviewed phase by phase at each phase acceptance; goal Done-when greps re-run at Gate D
- Findings: none open; review fixes made during phases are listed in each phase's Evidence

## Log
- created ledger with 5 phases; roadmap Phase 4 split in two goals: this one (M-03) first, then 20261129-gui-ipc-runtime (P-13, P-14, P-15, M-04), because P-13/P-14 touch the code this goal deletes
- Gate A approved by the user (2026-11-29) "with the recommendations": migrate leftover schema-2 sessions (phase-0002), port the v1 e2e suites to Tunnels before deleting them (phase-0001), make host upsert/delete rewrite Tunnel hops (phase-0002)
- Gate B: isolated branch goal/20261129-retire-v1-runtime from main@ab9cb52; replaces the completed 20261129-optimization-phase3b ledger (kept in Git history)
- Gate C: user said go; status executing
- phase-0001 begun by planner
- phase-0001 done: both v1 e2e suites ported one-to-one to Tunnels (18 tests); amended phase-0003 sub-task 5 to drop the old suite names from conduit-runtime DOX.md
- phase-0002 begun by planner
- phase-0002 done: src-tauri and conduit-tray off the v1 stack; leftover sessions migrate at any schema version; fixed 4 pre-existing Tunnel MITM-CA/host-import gaps; amended phase-0004 Context with the new IPC contract (keep runtime-lagged)
- phase-0003 begun by executor
- phase-0003 done: renamed runner.rs→supervisor.rs and trimmed v1 half (OpenSshLink, RusshLink, ProxyStack, DefaultEngine, run_session, SessionContext, start_proxies, forward_routing, TUNNEL_PROFILE); renamed manager.rs→config.rs (kept ManagerConfig); deleted SessionSnapshot from state.rs; git rm e2e_runtime.rs + openssh_e2e.rs; fixed lib.rs/tunnel_manager.rs/proxy_manager.rs/state.rs/Cargo.toml/DOX references; workspace clippy clean, cargo test --workspace all ok
- planner rewrote phase-0003 as rename-then-delete (no code copying) with exact item lists before delegating
- phase-0003 accepted by planner after review (see phase log); executor sub-p4a-0003 closed
- resumed by planner (Claude Code Opus) from HANDOVER.md: branch/baseline verified, tree clean, 9 Goal-ID commits since ab9cb52, no foreign commits; UI baseline npm check 0 errors / npm test 119 pass
- user switched executor to opencode neon medium (fallback opencode ornith apex); planner added an exact checklist to phase-0004 Context and moved phase-0004 to the executor (sub-task 4 stays planner-owned)
- executor opencode neon hit its provider quota (resets in ~98 h) before committing the phase-0004 begin marker; planner reverted its uncommitted marker edits (no code touched) and re-delegated to the fallback opencode remote-lm/ornith-1.5-35b-a3b-apex-mtp, one sub-task per turn
- planner review of sub-task 1: accepted with two fixes — mock.ts `ApiError("runtime", …)` in set_proxy_override → "proxy" (the executor report missed this mock.ts error), and collapsed leftover blank lines / renamed the "Session-editor helpers" comment in api.ts
- planner review of sub-task 2 part A (stores): accepted with fixes — deleteMitmCa had dropped Tunnel usage from the forced-delete check (now tunnels+proxies), dropped `?? []` on now-required Usage fields, removed an orphaned promoteHop doc comment, reworded the NEW_SESSION_ID comment
- planner review of sub-task 2 part B: accepted (check 0/0, stale-grep clean) with fixes — CaVaultSection usageNames now lists Tunnels too and its "affected" notice names Tunnels and Proxies; HostProfilesView empty-state no longer points at the removed Save-as-Profile hop button

- phase-0004 done (executor opencode ornith apex, coached one sub-task per turn) and accepted by planner after review fixes (CA delete check covers Tunnels, mock CA usage lists, stale copy) and a headless-Chrome mock smoke test
- planner tightened phase-0005: approach changed from a LegacyMitmConfig split to a JSON hoist pass (`hoist_nested_socks_block_web`) plus a top-level v1 field; full patch prototyped and verified in a scratch worktree (clippy, workspace tests, UI check/test/build)
- phase-0005 done (executor opencode ornith apex applied the planner-verified patch and ran checks, three coached turns) and accepted by planner after ledger fixes and a headless mock check
- Gate D: planner ran Full verification at 79c2e83 → exit 0; goal Done-when clauses checked; status awaiting-acceptance
- Accepted by the user (2026-11-29) "i accept, squash main, no release yet"; squash-merged into main as one commit; release (engine v0.7.0 tag, consumer re-pins) deferred
