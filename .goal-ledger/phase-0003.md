# phase-0003 — Run and fix on Windows

- Status: ongoing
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
1. [todo] Check the toolchain and position: `rustc --version`, `cargo --version`, and `git log -1 --format=%s` — done when: all three print and the subject contains `phase-0003`.
2. [todo] Run `cargo clippy -p conduit-openssh --all-targets --locked -- -D warnings` — done when: it exits 0.
3. [todo] Run `cargo test -p conduit-openssh --locked`, then `cargo test -p conduit-openssh --locked --lib orphan::` four more times — done when: all five runs exit 0.
4. [todo] Run `cargo test -p conduit-openssh --locked --lib dacl -- --nocapture` and `whoami /user`, and paste both outputs into `## Evidence` — done when: both tests pass, the `agent pipe` and `runtime dir` lines start with `D:P` (protected), and every `SDDL ` line has exactly one ACE whose printed `(trustee S-1-…)` equals the SID `whoami /user` prints (the ACE itself may show an alias such as `LA`; the file lines inherit it, shown as `ID`).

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

## Evidence
- (append-only: command → observed result)
