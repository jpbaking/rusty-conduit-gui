# GOAL — Prebuilt Tauri CLI from npm in the release workflow (F-11)

## Goal
- Goal ID: 20261130-tauri-cli-from-npm
- Outcome: The release workflow and the local build runbook use the prebuilt Tauri CLI that `npm ci` installs from `@tauri-apps/cli` (pinned exactly to `2.12.6` in `src-tauri/ui/package.json`), instead of compiling `tauri-cli` with `cargo install`.
- Done when: `src-tauri/ui/package.json`, `src-tauri/ui/package-lock.json`, `.github/workflows/release.yml`, `docs/RELEASING.md`, and `DOX.md` are byte-identical to the planner's pre-verified scratch commit `ba4cf8fefcda115d43c4b7fca82989f5cf6c5487`, `src-tauri/ui/node_modules/.bin/tauri --version` prints `tauri-cli 2.12.6`, and the Full verification command exits 0.
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0002

## Execution
- Execution mode: delegated
- Planner tier: Claude Fable 5 (plans, pre-verifies every phase in the scratch worktree `/tmp/rcg-f11`, reviews, accepts)
- Executor tier: opencode with `remote-lm/nvidia-nemotron-3.5-bolt-74b-a9b-24gb` (Nemotron, opencode's default model) in a herdr pane
- Full verification: cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked && python3 scripts/check-pure-rust-crypto.py && uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py && RUSTFLAGS="--cfg conduit_check_tauri_tray" cargo check -p rusty-conduit-gui --tests --features tauri/tray-icon --locked && CONDUIT_IPC_FIXTURES_DIR="$PWD/src-tauri/ui/src/lib" cargo test -p rusty-conduit-gui --lib --locked commands::tests::every_ && (cd src-tauri/ui && npm ci && npm run check && npm test && npm run build) && git diff --exit-code -- src-tauri/ui/dist && docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:1.7.7 -ignore 'label "windows-11-arm" is unknown' -ignore SC2086 .github/workflows/*.yml && git diff --exit-code ba4cf8fefcda115d43c4b7fca82989f5cf6c5487 -- src-tauri/ui/package.json src-tauri/ui/package-lock.json .github docs DOX.md

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261130-tauri-cli-from-npm
- Baseline commit: c484300abcfa5e870a849130a2b3a418e7dadbf3
- Starting upstream at start: origin/main@c484300abcfa5e870a849130a2b3a418e7dadbf3
- Work upstream at start: none

## Phases
- [done] phase-0001 — Pin @tauri-apps/cli 2.12.6 as a UI dev dependency
- [done] phase-0002 — Build release bundles with the npm Tauri CLI; update the runbook and DOX

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Gate D Full verification exit 0, 2026-11-30
- Blockers: none

## Review
- Reviewed by: planner (Claude Fable 5), 2026-11-30
- Verification result: Full verification exit 0: workspace clippy clean, 667 Rust tests passed, PURE_RUST_CRYPTO_OK, RELEASE_CONFIG_OK, tray check and IPC fixture tests passed, npm ci + check + 103 UI tests + build passed with src-tauri/ui/dist unchanged, actionlint clean (known windows-11-arm label and pre-existing SC2086 ignored), files identical to ba4cf8f
- Diff reviewed: c484300..HEAD, read in full; 5 non-ledger paths (release.yml, DOX.md, docs/RELEASING.md, src-tauri/ui/package.json, src-tauri/ui/package-lock.json), all inside a phase's Scope; every commit carries the Goal-ID; no merges or foreign commits
- Findings: none. Both phases came back with complete evidence and correct commits. The release workflow itself only runs on a v* tag, so its first real run is the next GUI release; validate-release-config.py and actionlint cover its shape

## Log
- created ledger with 2 phases. Roadmap follow-up F-11 (workspace `docs/OPTIMIZATION.md`). `taiki-e/install-action` was rejected: it has no `tauri-cli` manifest, and Tauri's binstall metadata expects a `.tgz` for `aarch64-apple-darwin` while the release ships a `.zip`, so `macos-latest` would silently compile from source. The npm CLI is the same Rust CLI, prebuilt per platform, with lockfile integrity hashes. It is run by path (`src-tauri/ui/node_modules/.bin/tauri`) from the repository root, because `npm run` would change the working directory to `src-tauri/ui`. The two actionlint SC2086 findings in `release.yml` (lines with `$RUST_TARGETS` and `$STAGE_ARGS`) are intentional word splitting already on `main`, hence `-ignore SC2086`
- 2026-11-30: user approved the plan, the goal branch, execution, and a local squash merge into main after a clean Gate D, with no push (Gates A–C)
- delegated phase-0001 to opencode (Nemotron) in herdr, with prepared commit message files
- 2026-11-30: executor completed phase-0001; all 4 sub-tasks done; Verify passed; committed as goal-ledger(done): phase-0001
- planner reviewed phase-0001: Verify re-run passed (lockfile identical to ba4cf8f, `tauri-cli 2.12.6`, dist unchanged)
- delegated phase-0002 to the same opencode (Nemotron) session
- 2026-11-30: executor completed phase-0002; all 5 sub-tasks done; Verify passed; committed as goal-ledger(done): phase-0002
- closed phase-0002 (executor); planner re-ran its Verify as part of the Full verification
- planner ran Gate D: passed
- 2026-11-30: accepted under the user's up-front approval; squash-merged into main as one commit, goal branch deleted, nothing pushed
