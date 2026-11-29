# phase-0001 — Pin the engine by rev; docs; failover-cooldown test

- Status: done
- Owner: executor
- Depends on: none
- Goal: Build against the untagged engine commit 71d62a7bc14ef1bc7de8d58282e6f7c29efc7192 with the `import` feature, say so in the docs and workflow comments, and update the one test that the engine's 3 s failover cooldown changes.
- Done when: every command in `## Verify` exits 0.
- Pattern to follow: the `Engine split` sentence in `../rusty-conduit-switch/DOX.md` (`grep -n 'by \`rev\` until' ../rusty-conduit-switch/DOX.md`)

## Context
The engine is not tagged until every optimization lands (user decision), so consumers pin its commit. The planner ran the full suite with only this pin: one test fails, `failover_chain_falls_through_to_direct_while_the_tunnel_is_down` in `crates/conduit-runtime/tests/u2_tunnels_proxies.rs`, because the engine now skips a profile whose dial just failed for `DEFAULT_FAILOVER_COOLDOWN` (3 s; engine divergence M-14). The user decided to keep that cooldown, so the test waits it out. `import` is added now for phase-0003 and turns on `routing`, the engine's only default feature, so nothing the GUI uses today is lost. Never run `cargo fmt` in this repo (it is not rustfmt-formatted and CI does not check formatting).

## Scope
- In: `Cargo.toml` (the engine line), `Cargo.lock`, `crates/conduit-runtime/tests/u2_tunnels_proxies.rs` (sub-task 3 only), `README.md`, `docs/RELEASING.md`, `.github/workflows/ci.yml`, `.github/workflows/release.yml` (the comment lines in sub-task 4 only), `DOX.md` (one line)
- Out: every other file, all of `crates/*/src/`, `src-tauri/`

## Sub-tasks
1. [done] In `Cargo.toml`, replace the line `rusty-conduit-engine = { git = "https://github.com/jpbaking/rusty-conduit-engine", tag = "v0.6.0" }` (line 20) with `rusty-conduit-engine = { git = "https://github.com/jpbaking/rusty-conduit-engine", rev = "71d62a7bc14ef1bc7de8d58282e6f7c29efc7192", features = ["import"] }`, and replace the comment line above it, `# Library-first proxy engine (U1, pinned via git tag).`, with `# Library-first proxy engine (U1), pinned by commit until the engine's v0.7.0 tag.` — done when: `grep -c 'rev = "71d62a7bc14ef1bc7de8d58282e6f7c29efc7192", features = \["import"\]' Cargo.toml` prints `1`.
2. [done] Run `cargo update -p rusty-conduit-engine` once (no other `cargo update`) — done when: `cargo build --workspace --locked` succeeds and `git diff Cargo.lock | grep -c '^[-+]source = "git+https://github.com/jpbaking/rusty-conduit-engine'` prints `2`.
3. [done] In `crates/conduit-runtime/tests/u2_tunnels_proxies.rs`, in `failover_chain_falls_through_to_direct_while_the_tunnel_is_down`, insert Block 1 directly after the two lines `        f.tunnels.start(bastion).await.unwrap();` and `        f.until_tunnel(bastion, SessionState::Connected).await;` that follow the comment `        // Tunnel back: routes through it again.` — done when: `cargo test --locked -p conduit-runtime --test u2_tunnels_proxies failover_chain` reports `1 passed`.
   Block 1:
   ```rust
           // The dial that failed while the Tunnel was down put it in the engine's failover
           // cooldown; wait that out before expecting the chain to prefer the Tunnel again.
           tokio::time::sleep(rusty_conduit_engine::upstream::DEFAULT_FAILOVER_COOLDOWN).await;
   ```
4. [done] Docs and workflow comments, with the exact replacements listed below — done when: `grep -rn 'v0\.6\.0' README.md docs/RELEASING.md DOX.md .github/workflows/ci.yml .github/workflows/release.yml Cargo.toml` prints nothing and `grep -c '71d62a7' .github/workflows/ci.yml .github/workflows/release.yml` prints `1` for each file.
   - `README.md` line 10 (added by the planner after the executor's escalation): replace ``embeds the shared [`rusty-conduit-engine`](https://github.com/jpbaking/rusty-conduit-engine) `v0.6.0`.`` with ``embeds the shared [`rusty-conduit-engine`](https://github.com/jpbaking/rusty-conduit-engine) (pinned by commit `71d62a7` until its `v0.7.0` tag).``
   - `README.md` line 51: replace ``from its Git tag `v0.6.0`, so no sibling checkout is needed.`` with ``by commit (`rev = "71d62a7bc14ef1bc7de8d58282e6f7c29efc7192"`, until the engine's `v0.7.0` tag), so no sibling checkout is needed.``
   - `docs/RELEASING.md`: replace `from its pinned Git tag:` with `from a pinned commit (until the engine's \`v0.7.0\` tag, then from that tag):`; in the toml block replace `tag = "v0.6.0" }` with `rev = "71d62a7bc14ef1bc7de8d58282e6f7c29efc7192", features = ["import"] }`; replace `Cargo fetches the tag on the first build` with `Cargo fetches that commit on the first build`; replace `change the \`tag\`, run` with `change the \`rev\` (or \`tag\`), run`; replace `**Release builds always use a tag,** never a branch,` with `**Release builds always pin a tag or an exact commit,** never a branch,`.
   - `.github/workflows/ci.yml` and `.github/workflows/release.yml`: in each, replace `# Cargo.toml pulls rusty-conduit-engine from its git tag (v0.6.0); fetching it with the` with `# Cargo.toml pulls rusty-conduit-engine by commit (rev 71d62a7); fetching it with the`.
   - `DOX.md` line 246: replace `` `rusty-conduit-engine` comes from a Git tag pinned in the root `Cargo.toml`. Changing the tag is a release-level change`` with `` `rusty-conduit-engine` is pinned in the root `Cargo.toml` (by `rev` until the engine's `v0.7.0` tag, with the `import` feature). Changing the pin is a release-level change``.
5. [done] Run every command in `## Verify` — done when: all exit 0.

## Verify
```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 scripts/check-pure-rust-crypto.py
uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py
test "$(grep -c 'rev = "71d62a7bc14ef1bc7de8d58282e6f7c29efc7192"' Cargo.toml)" = 1
git diff --exit-code HEAD -- crates/conduit-core crates/conduit-vault crates/conduit-ssh crates/conduit-openssh crates/conduit-tray crates/conduit-runtime/src src-tauri
```

## Escalate when
- `cargo update -p rusty-conduit-engine` changes packages other than the engine and the edges it newly declares → stop, set Status: needs-human — reason: paste `git diff --stat Cargo.lock` and the changed package names.
- A test other than `failover_chain_falls_through_to_direct_while_the_tunnel_is_down` fails, or that one still fails after Block 1 → stop, set Status: needs-human — reason: name the test and paste the failure.
- A doc sentence in sub-task 4 is not found exactly → stop, set Status: needs-human — reason: paste the current line.

## Log
- (append-only, one line per event)
- executor escalated: README.md line 10 also names `v0.6.0` and was not listed in sub-task 4
- planner answer (2026-11-29): added the README.md line 10 replacement to sub-task 4; also accepted the Cargo.lock edge change `tempfile` getrandom 0.4.3 → 0.3.4 (benign re-resolution, both versions stay in the lock); the executor's edits for sub-tasks 1-4 are in the tree from the blocked commit — finish sub-task 4, then run the checks, and mark each sub-task with its evidence
- sub-task 1 done: Cargo.toml engine line and comment replaced to rev pin with `import` feature
- sub-task 2 done: `cargo update -p rusty-conduit-engine` moved only the engine; `cargo build --workspace --locked` succeeded; Cargo.lock git-source diff = 2
- sub-task 3 done: Block 1 inserted; `cargo test --locked -p conduit-runtime --test u2_tunnels_proxies failover_chain` → 1 passed
- sub-task 4 done: README.md line 10 + line 51, docs/RELEASING.md (5 edits), ci.yml + release.yml comments, DOX.md line 246; `grep -rn 'v0\.6\.0'` prints nothing; both workflows show 71d62a7 = 1
- planner accepted phase-0001 (claude ornith): diff matches the sub-tasks plus the README line 10 answer; Verify re-run (680 passed, clippy clean, PURE_RUST_CRYPTO_OK, RELEASE_CONFIG_OK, no v0.6.0 left, no out-of-scope diff); the executor's sub-task 5 mark landed after its close commit and is included here

## Evidence
- (append-only: command → observed result)
- sub-task 1: `grep -c 'rev = "71d62a7bc14ef1bc7de8d58282e6f7c29efc7192", features = \["import"\]' Cargo.toml` → 1
- sub-task 2: `cargo update -p rusty-conduit-engine` → removed tag=v0.6.0#274dbdd4, added rev=71d62a7b#71d62a7b (engine only); `cargo build --workspace --locked` → Finished dev profile in 18.17s; `git diff Cargo.lock | grep -c '^[-+]source = "git+https://github.com/jpbaking/rusty-conduit-engine'` → 2
- sub-task 3: `cargo test --locked -p conduit-runtime --test u2_tunnels_proxies failover_chain` → test result: ok. 1 passed; 0 failed; finished in 3.09s
- sub-task 4: `grep -rn 'v0\.6\.0' README.md docs/RELEASING.md DOX.md .github/workflows/ci.yml .github/workflows/release.yml Cargo.toml` → (nothing, exit 1); `grep -c '71d62a7' .github/workflows/ci.yml .github/workflows/release.yml` → ci.yml:1, release.yml:1
- Verify: `cargo clippy --workspace --all-targets --locked -- -D warnings` → clean, Finished dev profile in 8.06s
- Verify: `cargo test --workspace --locked` → 680 passed, 0 failed (conduit-core 159, conduit-openssh 56+6, conduit-runtime 98+9+9+8, conduit-ssh 58+12+5, conduit-tray 22, conduit-vault 48+7, gui_lib 177+6; 1 ignored)
- Verify: `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK
- Verify: `uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py` → RELEASE_CONFIG_OK
- Verify: `test "$(grep -c 'rev = "71d62a7bc14ef1bc7de8d58282e6f7c29efc7192"' Cargo.toml)" = 1` → rev_count_ok
- Verify: `git diff --exit-code HEAD -- crates/conduit-core crates/conduit-vault crates/conduit-ssh crates/conduit-openssh crates/conduit-tray crates/conduit-runtime/src src-tauri` → exit 0 (no source changed)
