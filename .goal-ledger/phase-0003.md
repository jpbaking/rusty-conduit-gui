# phase-0003 — Run and fix on Windows

- Status: done
- Owner: executor
- Depends on: phase-0002
- Goal: Prove on a real Windows host that `conduit-openssh` passes its tests, that killing a parent kills its Job-guarded child, and that the agent pipe and runtime directory are owner-only.
- Done when: every command in `## Verify` exits 0 on Windows and `## Evidence` holds their output tails plus the SDDL lines and `whoami /user` output from sub-task 4.
- Pattern to follow: none

## Context
- Phases 1 and 2 were written and compile-checked on macOS. This is the first time the new Windows code runs. Your job is to run it and record results, not to redesign it.
- The Windows code is `crates/conduit-openssh/src/win_acl.rs` (owner-only security descriptors), its use in `agent_server.rs` and `runtime_dir.rs`, and the `JobGuard` kill test in `orphan.rs`.
- Use PowerShell or Git Bash, never WSL. Run every command from the repository root `rusty-conduit-gui`. Never run `cargo fmt` in this repository.
- Do not push. When you stop, the user carries your commits back to the macOS planner.

## Scope
- In: `crates/conduit-openssh/src/win_acl.rs` and the `#[cfg(windows)]` tests in `crates/conduit-openssh/src/orphan.rs`, `agent_server.rs`, and `runtime_dir.rs`, only for a fix-up that repairs a failing `## Verify` command
- Out: everything else, including non-test code outside `win_acl.rs`, `Cargo.toml`, `Cargo.lock`, `.github/`, `src-tauri/`, docs, and every other phase file

## Sub-tasks
1. [done] Check the toolchain and position: `rustc --version`, `cargo --version`, and `git log -1 --format=%s` — done when: all three print and the subject contains `phase-0003`.
2. [done] Run `cargo clippy -p conduit-openssh --all-targets --locked -- -D warnings` — done when: it exits 0.
3. [done] Run `cargo test -p conduit-openssh --locked`, then `cargo test -p conduit-openssh --locked --lib orphan::` four more times — done when: all five runs exit 0.
4. [done] Run `cargo test -p conduit-openssh --locked --lib dacl -- --nocapture` and `whoami /user`, and paste both outputs into `## Evidence` — done when: both tests pass, the `agent pipe` and `runtime dir` lines start with `D:P` (protected), and every `SDDL ` line has exactly one ACE whose printed `(trustee S-1-…)` equals the SID `whoami /user` prints (the ACE itself may show an alias such as `LA`; the file lines inherit it, shown as `ID`).

## Verify
```sh
cargo clippy -p conduit-openssh --all-targets --locked -- -D warnings
cargo test -p conduit-openssh --locked
```

## Escalate when
- A failure is outside the In scope → stop, set Status: needs-human — reason: the failing command and its last 40 lines of output.
- A DACL test fails because the read-back string differs from what the test expects (for example, extra ACEs, or `GA` reported as `FA`) → stop, set Status: needs-human — reason: the exact SDDL string printed.
- The `JobGuard` kill test fails with the child still running → stop, set Status: needs-human — reason: the output and `tasklist` result.

## Log
- began phase (executor, Windows host, PowerShell + Git Bash, no WSL); the goal-ledger-execute skill is not installed here, so this phase file is followed by hand
- sub-task 1: toolchain present (rustup, MSVC host); the subject was the begin marker `goal-ledger(begin): phase-0003 — Run and fix on Windows` (the delegation commit `e7d957d` sits right before it)
- sub-tasks 2–4: every check passed on the first run; no fix-up needed, so no file in the In scope changed
- sub-task 4: the trustee SID equals `whoami /user` on every line; the account is a plain local user, so no alias (such as `LA`) appeared
- phase done

## Evidence
- `rustc --version` → `rustc 1.100.1 (20ddd0171 2026-11-25)`; `cargo --version` → `cargo 1.100.1 (3acc79c0c 2026-11-05)`; `git log -1 --format=%s` → `goal-ledger(begin): phase-0003 — Run and fix on Windows`
- `cargo clippy -p conduit-openssh --all-targets --locked -- -D warnings` → exit 0; tail: `Checking conduit-openssh v0.1.0 (...)` / `Finished \`dev\` profile [unoptimized + debuginfo] target(s) in 3m 42s`
- `cargo test -p conduit-openssh --locked` → exit 0; lib `45 passed; 0 failed; 1 ignored` (the ignored one is `orphan::parent_kill_tests::helper_parent`, the helper parent); conduit-worker 0 tests; `tests\openssh_loopback.rs` 0 tests on Windows; doc-tests 0. Ran on Windows: `orphan::parent_kill_tests::orphan_guard_stops_child_when_parent_process_is_killed ... ok`, `agent_server::windows_tests::agent_pipe_dacl_is_owner_only ... ok`, `runtime_dir::tests::runtime_dir_dacl_is_owner_only ... ok`
- `cargo test -p conduit-openssh --locked --lib orphan::` runs 2–5 → all exit 0, each `1 passed; 0 failed; 1 ignored; 44 filtered out` (0.29–0.31s) with `orphan_guard_stops_child_when_parent_process_is_killed ... ok`
- `cargo test -p conduit-openssh --locked --lib dacl -- --nocapture` → exit 0, `2 passed; 0 failed`; output:
  ```
  SDDL agent pipe: D:P(A;;FA;;;S-1-5-21-3199244641-1404177525-4054567088-1002) (trustee S-1-5-21-3199244641-1404177525-4054567088-1002)
  SDDL runtime dir: D:P(A;OICI;FA;;;S-1-5-21-3199244641-1404177525-4054567088-1002) (trustee S-1-5-21-3199244641-1404177525-4054567088-1002)
  test agent_server::windows_tests::agent_pipe_dacl_is_owner_only ... ok
  SDDL runtime marker file: D:(A;ID;FA;;;S-1-5-21-3199244641-1404177525-4054567088-1002) (trustee S-1-5-21-3199244641-1404177525-4054567088-1002)
  SDDL runtime file: D:(A;ID;FA;;;S-1-5-21-3199244641-1404177525-4054567088-1002) (trustee S-1-5-21-3199244641-1404177525-4054567088-1002)
  test runtime_dir::tests::runtime_dir_dacl_is_owner_only ... ok
  ```
- `whoami /user` → `jephe-minipc\j.baking  S-1-5-21-3199244641-1404177525-4054567088-1002`
- Sub-task 4 check: the `agent pipe` and `runtime dir` lines start with `D:P` (protected); every `SDDL ` line has exactly one ACE, and its trustee equals the `whoami /user` SID; both file lines inherit it (`ID`)
