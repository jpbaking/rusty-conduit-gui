# phase-0002 — Windows owner-only DACLs and the Job Object kill test, compile-checked from macOS

- Status: todo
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
1. [todo] Add `windows-sys = { version = "0.61", features = ["Win32_Foundation", "Win32_Security", "Win32_Security_Authorization", "Win32_Storage_FileSystem", "Win32_System_Threading"] }` to the root `[workspace.dependencies]` and `windows-sys = { workspace = true }` under `[target.'cfg(windows)'.dependencies]` in `crates/conduit-openssh/Cargo.toml`; refresh the lock with `cargo check -p conduit-openssh --target x86_64-pc-windows-gnu` (without `--locked`) — done when: `git diff Cargo.lock` only adds `windows-sys 0.61.2` to dependency lists.
2. [todo] Write `src/win_acl.rs` as described in Context, with `pub(crate) fn owner_only_dir() -> io::Result<SecurityAttributes>` and `owner_only_pipe()` — done when: Windows clippy passes.
3. [todo] Use it in `agent_server.rs` (`create` for both the first and later pipe instances) and in `runtime_dir.rs` (`create_private_dir` on Windows) — done when: Windows clippy passes and host clippy still passes.
4. [todo] Add Windows tests whose names contain `dacl` and which each print `SDDL <string>` before asserting: the runtime directory and its marker file read back (`GetNamedSecurityInfoW` + `ConvertSecurityDescriptorToStringSecurityDescriptorW`) as a protected DACL with exactly one ACE, for the current user's SID; the agent pipe, opened as a client from the test, reads back the same way (`GetSecurityInfo`); and the `JobGuard` kill-the-parent test in `orphan.rs` — done when: Windows clippy with `--all-targets` passes.
5. [todo] Update `crates/conduit-openssh/DOX.md` (Local Contracts: Windows pipes and runtime directories are owner-only via `src/win_acl.rs`; Feature Map file lists) — done when: the doc names `win_acl.rs`.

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
- (append-only, one line per event)

## Evidence
- (append-only: command → observed result)
