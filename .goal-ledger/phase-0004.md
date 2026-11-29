# phase-0004 — Bound SSH forward relays and type the russh not-connected error (P-15)

- Status: done
- Owner: executor
- Depends on: none
- Goal: Remote (`-R`) and local (`-L`) forward relays have a concurrency cap and a connect timeout, and a disconnected `RusshDialer` fails with a typed `DialError::NotConnected`.
- Done when: the `## Verify` block exits 0 and the new test `disconnected_dialer_error_is_typed_not_connected` passes.
- Pattern to follow: `crates/conduit-openssh/src/dialer.rs:72` (the `not_connected` helper that wraps `DialError::NotConnected` with `.into_io()`)

## Context
- `rusty_conduit_engine::upstream::dial_error` classifies an `io::Error` by downcasting to `DialError` first, then by kind. `io::ErrorKind::NotConnected` is NOT one of the kinds it maps to `NotConnected`, so today a disconnected russh Tunnel is classified as `DialError::Other`, unlike the OpenSSH dialer. That is the bug sub-task 1 fixes. Leave `map_open_error` in the same file unchanged.
- `crates/conduit-ssh/src/handler.rs:153` reserves a slot in the inbound channel with `try_reserve` and rejects the SSH channel with `ResourceShortage` when the queue is full. So when `relay_inbound` stops receiving at its cap, new remote connections are refused cleanly without stalling the SSH session. Do not change `handler.rs`.
- The planner decided: cap = 1024 concurrent relays per forward, relay connect timeout = 10 s. Do not make them configurable. No unit test for the timeout (it needs real sockets plus paused time, which is flaky).
- De-scoped by the planner (do not do): bounding `NestedTransport` (`crates/conduit-ssh/src/nested.rs`; a bounded writer deadlocks the hop chain), pre-resolving `TunnelForwardDialer` (would make Tunnel edits stale), caching `Socks5Dialer` in `OpenSshDialer`.
- Never run `cargo fmt` in this repository.
- The planner pre-verified this phase in a scratch worktree on top of the earlier phases (clippy clean, its tests and the UI gates passed). The exact change is `/tmp/rcg-4b-patches/phase-0004.patch`. Each sub-task applies part of it with `git apply --include=<path>`; never hand-edit those files instead. If the patch file is missing or `git apply` reports an error, escalate.

## Scope
- In: `crates/conduit-ssh/src/dialer.rs`, `crates/conduit-ssh/src/reverse.rs`, `crates/conduit-runtime/src/port_forward.rs`
- Out: `crates/conduit-ssh/src/nested.rs`, `crates/conduit-ssh/src/handler.rs`, `crates/conduit-runtime/src/forward_dialer.rs`, `crates/conduit-openssh/**`, everything else

## Sub-tasks
1. [done] Typed `DialError::NotConnected` from `not_connected` and test `disconnected_dialer_error_is_typed_not_connected`: run `git apply --include=crates/conduit-ssh/src/dialer.rs /tmp/rcg-4b-patches/phase-0004.patch` — done when: `cargo test -p conduit-ssh --locked dialer` passes.
2. [done] Reverse relay cap and connect timeout (`MAX_RELAYS`, `RELAY_CONNECT_TIMEOUT`): run `git apply --include=crates/conduit-ssh/src/reverse.rs /tmp/rcg-4b-patches/phase-0004.patch` — done when: `cargo test -p conduit-ssh --locked reverse` passes.
3. [done] Local forward relay cap (`MAX_RELAYS` guard on the accept arm): run `git apply --include=crates/conduit-runtime/src/port_forward.rs /tmp/rcg-4b-patches/phase-0004.patch` — done when: `cargo test -p conduit-runtime --locked port_forward` passes.
4. [done] Run the `## Verify` block and record each command's result in `## Evidence` — done when: every command exits 0.

## Verify
```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test -p conduit-ssh --locked
cargo test -p conduit-runtime --locked
```

## Escalate when
- `JoinSet::len` is not available or does not compile in the `tokio::select!` guard → stop, set Status: needs-human — reason: paste the compiler error.
- Any existing test in `conduit-ssh` or `conduit-runtime` fails after your change → stop, set Status: needs-human — reason: name the test and paste its failure.
- A change seems to need a file listed under `Out` → stop, set Status: needs-human — reason: which file and why.

- `/tmp/rcg-4b-patches/phase-0004.patch` is missing or `git apply` reports an error → stop, set Status: needs-human — reason: paste the `git apply` output; do not edit the files by hand.

## Log
- (append-only, one line per event)
- planner: replaced the per-file code instructions with the pre-verified patch; same content as drafted, plus doc comments on the new constants

## Evidence
- (append-only: command → observed result)
- sub-task 1: `git apply --include=crates/conduit-ssh/src/dialer.rs /tmp/rcg-4b-patches/phase-0004.patch` → applied cleanly; `cargo test -p conduit-ssh --locked dialer` → 5 passed; 0 failed (incl. disconnected_dialer_error_is_typed_not_connected)
- sub-task 2: `git apply --include=crates/conduit-ssh/src/reverse.rs /tmp/rcg-4b-patches/phase-0004.patch` → applied cleanly; `cargo test -p conduit-ssh --locked reverse` → 4 passed; 0 failed (unit) + 2 integration
- sub-task 3: `git apply --include=crates/conduit-runtime/src/port_forward.rs /tmp/rcg-4b-patches/phase-0004.patch` → applied cleanly; `cargo test -p conduit-runtime --locked port_forward` → 2 passed; 0 failed (unit) + integration
- Verify `cargo clippy --workspace --all-targets --locked -- -D warnings` → exit 0
- Verify `cargo test -p conduit-ssh --locked` → exit 0; 59+12+5 passed; 0 failed
- Verify `cargo test -p conduit-runtime --locked` → exit 0; 87+9+9+8 passed; 0 failed
