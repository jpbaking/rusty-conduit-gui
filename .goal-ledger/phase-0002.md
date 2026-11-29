# phase-0002 — Windows owner-only DACLs and the Job Object kill test, compile-checked from macOS

- Status: done
- Owner: planner
- Depends on: phase-0001
- Goal: On Windows, the agent pipe and runtime directory are created with a protected, current-user-only DACL, and the existing `JobGuard` gets a kill-the-parent test; all of it compiles for Windows from macOS.
- Done when: `cargo clippy -p conduit-openssh --all-targets --locked --target x86_64-pc-windows-gnu -- -D warnings` passes and the rest of `## Verify` passes.
- Pattern to follow: `crates/conduit-openssh/src/agent_server.rs:148-153` (pipe creation) and `crates/conduit-openssh/src/runtime_dir.rs:146-155` (`create_private_dir`)

## Context
- Decision: a new `#[cfg(windows)]` module `crates/conduit-openssh/src/win_acl.rs` builds a security descriptor from SDDL with the current user's SID (`OpenProcessToken` + `GetTokenInformation(TokenUser)` + `ConvertSidToStringSidW`, then `ConvertStringSecurityDescriptorToSecurityDescriptorW`): `D:P(A;OICI;FA;;;<sid>)` for directories (files inside inherit it) and `D:P(A;;GA;;;<sid>)` for pipes. It owns the descriptor and frees it with `LocalFree` on drop. Owner only: no SYSTEM or Administrators ACE.
- The pipe uses tokio's `ServerOptions::create_with_security_attributes_raw`; the directory uses `CreateDirectoryW` with the same attributes, mapping `ERROR_ALREADY_EXISTS` to `io::ErrorKind::AlreadyExists` so the retry loop in `create_in` still works.
- Use `windows-sys 0.61` (already in `Cargo.lock` transitively): add it to the root `[workspace.dependencies]` and reference it with `workspace = true` from `conduit-openssh` under `cfg(windows)`. Leave the hand-written `JobGuard` FFI in `orphan.rs` as it is.
- The askpass endpoint on Windows is a token-authenticated loopback TCP port, not a pipe; it is out of scope.
- The `JobGuard` kill test mirrors phase-0001's helper pattern: the helper spawns `ping -n 60 127.0.0.1`, assigns a `JobGuard`, prints `CHILD <pid>`; the outer test kills the helper and asserts `tasklist /FI "PID eq <pid>" /NH` no longer lists the PID within 10 s.
- Never run `cargo fmt` in this repository.

## Scope
- In: `Cargo.toml` (root `[workspace.dependencies]`), `Cargo.lock` (dependency lists only), `crates/conduit-openssh/Cargo.toml`, `crates/conduit-openssh/src/win_acl.rs` (new), `crates/conduit-openssh/src/lib.rs` (module declaration), `crates/conduit-openssh/src/agent_server.rs`, `crates/conduit-openssh/src/runtime_dir.rs`, `crates/conduit-openssh/src/orphan.rs` (Windows test only), `crates/conduit-openssh/DOX.md`
- Out: `crates/conduit-openssh/src/askpass.rs`, `crates/conduit-openssh/src/supervisor.rs`, `.github/workflows/`, macOS and Linux code paths, every other crate

## Sub-tasks
1. [done] Add `windows-sys = { version = "0.61", features = ["Win32_Foundation", "Win32_Security", "Win32_Security_Authorization", "Win32_Storage_FileSystem", "Win32_System_Threading"] }` to the root `[workspace.dependencies]` and `windows-sys = { workspace = true }` under `[target.'cfg(windows)'.dependencies]` in `crates/conduit-openssh/Cargo.toml`; refresh the lock with `cargo check -p conduit-openssh --target x86_64-pc-windows-gnu` (without `--locked`) — done when: `git diff Cargo.lock` only adds `windows-sys 0.61.2` to dependency lists.
2. [done] Write `src/win_acl.rs` as described in Context, with `pub(crate) fn owner_only_dir() -> io::Result<SecurityAttributes>` and `owner_only_pipe()` — done when: Windows clippy passes.
3. [done] Use it in `agent_server.rs` (`create` for both the first and later pipe instances) and in `runtime_dir.rs` (`create_private_dir` on Windows) — done when: Windows clippy passes and host clippy still passes.
4. [done] Add Windows tests whose names contain `dacl` and which each print `SDDL <string>` before asserting: the runtime directory and its marker file read back (`GetNamedSecurityInfoW` + `ConvertSecurityDescriptorToStringSecurityDescriptorW`) as a protected DACL with exactly one ACE, for the current user's SID; the agent pipe, opened as a client from the test, reads back the same way (`GetSecurityInfo`); and the `JobGuard` kill-the-parent test in `orphan.rs` — done when: Windows clippy with `--all-targets` passes.
5. [done] Update `crates/conduit-openssh/DOX.md` (Local Contracts: Windows pipes and runtime directories are owner-only via `src/win_acl.rs`; Feature Map file lists) — done when: the doc names `win_acl.rs`.

6. [done] Fix-up from PR #1 Windows CI: the DACL tests compare the ACE trustee as text, but Windows prints well-known accounts as SDDL aliases (the runner is the built-in Administrator, shown as `LA`); resolve the trustee to its canonical SID (`ConvertStringSidToSidW` + `ConvertSidToStringSidW`) before comparing, and print it — done when: Windows clippy passes and the PR's Windows CI job passes.
## Verify
```sh
cargo clippy -p conduit-openssh --all-targets --locked -- -D warnings
cargo clippy -p conduit-openssh --all-targets --locked --target x86_64-pc-windows-gnu -- -D warnings
cargo test -p conduit-openssh --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

## Escalate when
- `windows-sys 0.61` lacks one of the named functions under the listed features → stop, set Status: needs-human — reason: the missing item and the feature it needs.
- The lock refresh changes anything beyond adding `windows-sys 0.61.2` to dependency lists → stop, set Status: needs-human — reason: the diff.
- tokio's `create_with_security_attributes_raw` is unavailable in the locked tokio → stop, set Status: needs-human — reason: the tokio version.

## Log
- began phase (planner)
- sub-task 1: windows-sys added to [workspace.dependencies] and conduit-openssh (cfg(windows)); lock gains one line
- sub-task 2: `win_acl.rs` as planned; `create_owner_only_dir` relies on std mapping ERROR_ALREADY_EXISTS to ErrorKind::AlreadyExists, so `create_in`'s retry loop is unchanged
- sub-task 3: `platform::create` made pub(super) for the pipe test; `create_private_dir` split into Windows and non-Windows versions
- sub-task 4: tests `agent_pipe_dacl_is_owner_only` (agent_server::windows_tests), `runtime_dir_dacl_is_owner_only` (directory protected; marker and a written file inherit the single ACE, not protected), and the Windows half of `parent_kill_tests` (ping under a JobGuard; tasklist check)
- formatting: no cargo fmt; `rustfmt --check` on the touched files showed differences only in new lines, applied by hand; `src/lib.rs` keeps a pre-existing import-order difference that predates this goal
- planner amended phase-0003 sub-task 4: only the directory and pipe DACLs are protected; inherited file DACLs are not
- phase done
- reopened by the planner before phase-0003 started: PR #1 Windows CI printed `D:P(A;;FA;;;LA)` and `D:P(A;OICI;FA;;;LA)` (correct DACLs) but both DACL tests failed on the textual SID comparison
- sub-task 6: `assert_owner_only` resolves the ACE trustee to its canonical SID (ConvertStringSidToSidW + ConvertSidToStringSidW), compares that, and prints `(trustee S-1-…)` after each SDDL line; pushed to PR #1 for the Windows CI verdict
- phase done again

## Evidence
- `git diff Cargo.lock` → one line: `"windows-sys 0.61.2"` added to the conduit-openssh dependencies
- deliberate type error in each of win_acl.rs, agent_server.rs (test), runtime_dir.rs (test), orphan.rs (Windows test) → Windows clippy reports E0308 each time; files restored, so every Windows change is type-checked
- phase Verify: host clippy clean; Windows clippy (x86_64-pc-windows-gnu) clean; `cargo test -p conduit-openssh --locked` → lib 57 passed 1 ignored, loopback 6 passed
- Full verification (GUI gate) on macOS → exit 0; Rust tests 667 passed 0 failed; PURE_RUST_CRYPTO_OK; UI check, tests, build ok; `src-tauri/ui/dist` unchanged
- PR #1 CI run 1 (d34e7c5) → Windows job failed: `SDDL agent pipe: D:P(A;;FA;;;LA)`, `SDDL runtime dir: D:P(A;OICI;FA;;;LA)`; DACLs correct, textual SID comparison failed; macOS and Linux jobs passed
- fix-up d8548c1: Windows clippy (forced recheck) clean; host clippy clean
- PR #1 CI run 2 (d8548c1) → Frontend, Rust and E2E on ubuntu-22.04, macos-latest, windows-latest all SUCCESS; Windows log shows `agent_pipe_dacl_is_owner_only ... ok`, `runtime_dir_dacl_is_owner_only ... ok`, `orphan_guard_stops_child_when_parent_process_is_killed ... ok`
