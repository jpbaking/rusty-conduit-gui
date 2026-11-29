# GOAL — Optimization roadmap Phase 3b for rusty-conduit-gui

## Goal
- Goal ID: 20261129-optimization-phase3b
- Outcome: rusty-conduit-gui builds against the current untagged engine (`rev` pin, with the `import` feature), stores Proxy routing in the engine's `Serialize` routing types instead of its own copy (same JSON for the frontend and saved files), imports AirSwitch / ZeroOmega / SwitchyOmega backups through the engine's importer (gaining nested SwitchProfile / VirtualProfile / rule-list flattening and the B-08 fixes, keeping colors and Vault secret extraction), and follows linked switch TOML files with `notify` events instead of 250 ms polling (M-02 consumer side) — with user-visible behavior unchanged except the recorded differences.
- Done when: the Full verification command exits 0; `Cargo.toml` pins the engine by `rev` (71d62a7bc14ef1bc7de8d58282e6f7c29efc7192, from goal 20261129-engine-import-color); `crates/conduit-core/src/v2_model.rs` defines no routing struct or enum of its own and `v2_mapping.rs` has no routing field-by-field conversion; `airswitch_import.rs` converts through `rusty_conduit_engine::import::convert`; `toml_watcher.rs` has no polling loop; every phase `## Verify` passes.
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0004

## Execution
- Execution mode: delegated
- Planner tier: Claude Code (Fable 5)
- Executor tier: claude --model ornith --effort high via the herdr-subagent skill
- Full verification: cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked && python3 scripts/check-pure-rust-crypto.py && uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py && RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked && (cd src-tauri/ui && npm run check && npm test)

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261129-optimization-phase3b
- Baseline commit: f0e5d01c209de899cac6089b9e249a2b6e1a8d0c
- Starting upstream at start: origin/main@f0e5d01c209de899cac6089b9e249a2b6e1a8d0c
- Work upstream at start: none

## Phases
- [done] phase-0001 — Pin the engine by rev; docs; failover-cooldown test
- [done] phase-0002 — Engine routing types under the GUI's names
- [done] phase-0003 — The engine's .bak importer behind import_airswitch_bak
- [done] phase-0004 — notify-driven external TOML watcher

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Gate D (Full verification exit 0)
- Blockers: none

## Review
- Reviewed by: planner, Claude Code, 2026-11-29
- Verification result: pass — Full verification exit 0 at the phase-0004 close (clippy clean; 683 tests; PURE_RUST_CRYPTO_OK; RELEASE_CONFIG_OK; tray check; npm check + test); watcher tests also pass on Linux (Docker, inotify)
- Diff reviewed: f0e5d01..HEAD: each phase diff read as it landed (phases 1-2 compared file by file with the planner trial); 21 non-ledger paths, all within phase Scope: In; 12 Goal-ID commits, no merges; goal Done-when holds (rev 71d62a7 pin with import; no routing struct in v2_model; no routing conversion in v2_mapping; importer through engine convert; watcher event-driven, with polling only as the no-OS-events fallback)
- Findings: none open. Fixed during execution: README.md line 10 missing from phase-0001 (executor escalated, planner answered); the approve commit left the previous goal's phase-0005/0006 files (removed in a follow-up commit). Accepted: two benign Cargo.lock edge re-resolutions (tempfile → getrandom 0.3.4). Behavior differences: 3 s failover cooldown also in the GUI (engine M-14, user decision); key order inside a Proxy's routing JSON is alphabetical (values unchanged); importer flattens nested SwitchProfile / VirtualProfile / rule lists, applies B-08 fixes, and uses the engine's warning wording; External TOML link mode reacts to file events instead of polling every 250 ms

## Log
- created ledger with 4 phases; replaces the completed ledger 20261128-optimization-phase1 (kept in Git history)
- source plan: rusty-conduit-series/docs/OPTIMIZATION.md roadmap Phase 3b for rusty-conduit-gui (M-02: Serialize routing AST, importer, notify watcher; engine pin)
- user decisions (2026-11-29): keep the engine's 3 s failover cooldown in the GUI (update the one test that expects an immediate return to the Tunnel); add the AirSwitch color to the engine's ImportedProfile first (goal 20261129-engine-import-color) so the importer swap keeps colors; executor claude --model ornith --effort high
- planner evidence (scratch trial, engine c2f1f8b): pin only → 679 passed, 1 failed (`failover_chain_falls_through_to_direct_while_the_tunnel_is_down`, the cooldown); with the routing type swap, the JSON-shape test, and the cooldown wait → clippy clean, 680 passed; persisted routing fields across GUI history are all engine fields (strict `deny_unknown_fields` loads every saved config); the frontend sends only typed rule fields
- planner decisions: the GUI keeps its routing type names as aliases of the engine types (`RoutingRule = RuleConfig`, ...) so call sites stay; `Proxy.routing` gets a `serialize_with` that writes default-valued fields (`rules`, `resolve_dns`, `inherit`, `match_all`, `disabled`) so the frontend's TypeScript types and saved files see the same values (key order inside `routing` becomes alphabetical; values unchanged); `RoutingRule::to_target` becomes the free function `rule_to_target`; never run `cargo fmt` in this repo (it is not rustfmt-formatted and CI does not check formatting); the importer adapter and the watcher are planner-owned (design work)
- user approved and said go (Gates A-C) on 2026-11-29; engine goal 20261129-engine-import-color merged as 71d62a7 and pushed; CLIs re-pinned to it; planner filled the engine commit into phase-0001; Gate B: branch goal/20261129-optimization-phase3b from main at baseline f0e5d01c209de899cac6089b9e249a2b6e1a8d0c
- delegated phase-0001 to claude ornith via herdr-subagent
- removed the previous goal's leftover phase-0005 / phase-0006 files (kept in Git history), missed in the approve commit
- planner answered phase-0001's escalation (README.md line 10 added to sub-task 4; getrandom lock edge accepted) and returned the phase to the executor
- phase-0001 done by executor: engine pinned by rev with import feature, Cargo.lock updated, failover cooldown test waits out 3 s, all docs/workflows/DOX updated, Verify block all pass (clippy clean, 680 tests passed)
- planner accepted phase-0001; dry-ran phase-0002's edits on HEAD (all anchors match); delegated phase-0002 to the same claude ornith session
- phase-0002 done by executor: conduit-core routing types replaced with engine's `Serialize` types under the GUI's names as aliases, field-by-field conversion deleted, `Proxy.routing` gets `serialize_with` writing default-valued fields, `RoutingRule::to_target` → free `rule_to_target`, new JSON test `proxy_routing_serializes_default_fields_in_full`, Verify block all pass (clippy clean, 680 tests passed)
- planner accepted phase-0002 and closed the claude session; began phase-0003 (planner-owned; adapter pre-built in a scratch worktree)
- phase-0003 done (planner): engine importer adapter; began phase-0004
- phase-0004 done (planner): notify watcher; status in-review
- Gate D passed — awaiting acceptance
- user accepted 2026-11-29 and asked to push; squash-merged into main (goal branch never pushed)
