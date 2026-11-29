# phase-0001 — macOS fork watchdog for the main ssh and kill-the-parent tests

- Status: done
- Owner: planner
- Depends on: none
- Goal: `orphan::guard_command` arms a forked watchdog on macOS, and a test that kills a helper parent process hard proves the guarded child dies on macOS and Linux.
- Done when: `cargo test -p conduit-openssh --locked --lib orphan::` passes 5 runs in a row on macOS and once in the Linux container, and the rest of `## Verify` passes.
- Pattern to follow: `rusty-conduit-ssh/src/parent_death.rs` in the workspace (the macOS `imp` module, proven by goal `20261130-parent-death-watchdogs`) and `crates/conduit-openssh/src/orphan.rs:14-27` (`guard_command`)

## Context
- `supervisor.rs:421` already calls `orphan::guard_command` for the main `ssh`, but it is a no-op off Linux, so on macOS the main `ssh` outlives a killed GUI and keeps its `-R` ports. Port the CLI's macOS watchdog into `guard_command` unchanged in behavior: in `pre_exec`, check `getppid()`, fork; the grandchild closes fds >= 3 (std's exec-status pipe is among them), `setsid()`, puts `/dev/null` on 0–2 (so the GUI's stderr pipe sees EOF when `ssh` exits), watches the parent and `ssh` with `kqueue` `NOTE_EXIT`, and on parent exit sends `SIGTERM`, then `SIGKILL` after 3 s.
- `guard_command` takes a `std::process::Command` (`CommandExt::pre_exec`), not tokio's.
- Leave `watch_parent` and `conduit-worker` alone: the hop-proxy's inner `ssh` already dies with its parent, the outer `ssh`, which this phase now guards.
- The kill-the-parent test re-runs the test binary as the parent: the outer test starts `std::env::current_exe()` with `--exact orphan::tests::helper_parent --ignored --nocapture` and `CONDUIT_ORPHAN_HELPER=1`; the ignored helper spawns a guarded `/bin/sleep 30`, prints `CHILD <pid>`, and sleeps; the outer test reads that line, `SIGKILL`s the helper, and asserts the child is gone within 10 s. On Linux this exercises `PR_SET_PDEATHSIG` too.
- Never run `cargo fmt` in this repository; format by hand in the surrounding style.

## Scope
- In: `crates/conduit-openssh/src/orphan.rs`, `crates/conduit-openssh/DOX.md`
- Out: `crates/conduit-openssh/src/supervisor.rs`, `crates/conduit-openssh/src/bin/conduit-worker.rs`, Windows code (phase-0002), every other crate

## Sub-tasks
1. [done] Add the macOS watchdog to `guard_command` under `#[cfg(target_os = "macos")]`, and update the module doc comment (macOS: forked watchdog for the main `ssh`; `watch_parent` for the hop-proxy's inner `ssh`) — done when: `cargo clippy -p conduit-openssh --all-targets --locked -- -D warnings` passes on macOS.
2. [done] Make the existing Linux tests module `#[cfg(all(test, unix))]` where the tests are Unix-generic, keep Linux-only tests gated to Linux, and add `helper_parent` plus `orphan_guard_stops_child_when_parent_process_is_killed` — done when: `cargo test -p conduit-openssh --locked --lib orphan::` passes 5 runs in a row on macOS.
3. [done] Negative control: make the macOS branch of `guard_command` a no-op, run the new test, restore — done when: the no-op run fails, the restored file is byte-identical to before (`cmp`), and the restored run passes; kill any orphaned `sleep` it left.
4. [done] Run the orphan tests on Linux in Docker (command in `## Verify`) — done when: it exits 0.
5. [done] Update `crates/conduit-openssh/DOX.md`: the orphan contract line (Linux `PR_SET_PDEATHSIG` with the `conduit-ssh-parent` thread; macOS forked watchdog in `guard_command`, plus `watch_parent` for the hop-proxy's inner `ssh`; Windows per-child Job Object) and the `pkill -9` limitation — done when: the line names all three platforms correctly.

## Verify
```sh
cargo clippy -p conduit-openssh --all-targets --locked -- -D warnings
cargo test -p conduit-openssh --locked
for i in 1 2 3 4 5; do cargo test -p conduit-openssh --locked --lib orphan:: || exit 1; done
docker run --rm --init -v "$(cd .. && pwd)":/ws -w /ws/rusty-conduit-gui -e CARGO_TARGET_DIR=/tmp/target rust:1-bookworm sh -c 'cargo test -p conduit-openssh --locked --lib orphan::'
```

## Escalate when
- The helper-process pattern is unreliable (any failure in 5 runs, or libtest output hides the `CHILD` line) → stop, set Status: needs-human — reason: the output.
- The Linux container cannot build `conduit-openssh` (a missing system library) → stop, set Status: needs-human — reason: the error.
- Any change outside `## Scope` seems necessary → stop, set Status: needs-human — reason: the file and why.

## Log
- began phase (planner)
- sub-task 1: macOS watchdog added as `orphan::watchdog`, armed from `guard_command`; module and function docs updated
- sub-task 2: kill test lives in a new `parent_kill_tests` module (`#[cfg(all(test, unix))]`), so the helper is `orphan::parent_kill_tests::helper_parent`, not `orphan::tests::helper_parent`; the Linux-only `tests` module is unchanged. First runs failed: libtest prints `test <name> ... ` without a newline, so `CHILD` was mid-line; the parser now takes the text after the last `CHILD `. The helper waits on its child instead of sleeping (clippy zombie_processes)
- sub-task 3: negative control failed as expected; the test's own cleanup killed the orphaned sleep
- sub-task 5: DOX orphan contract rewritten for all three platforms
- phase done

## Evidence
- `cargo clippy -p conduit-openssh --all-targets --locked -- -D warnings` → clean
- helper run by hand → printed `CHILD 36613`; after `timeout` killed it, no `sleep 30` was left
- `cargo test -p conduit-openssh --locked --lib orphan::` ×5 on macOS → 5× "1 passed; 1 ignored" (0.06 s)
- macOS `guard_command` branch made a no-op → "the guarded child outlived its killed parent", FAILED after 10.0 s; restored file identical (`cmp`) → passes
- docker rust:1-bookworm --init, `cargo test -p conduit-openssh --locked --lib orphan::` → 4 passed, 1 ignored (new test plus the three Linux tests)
- phase Verify: clippy clean; `cargo test -p conduit-openssh --locked` → lib 57 passed 1 ignored, openssh_loopback 6 passed (real ssh through the new watchdog)
