# phase-0001 — Tunnel end-to-end coverage for what only the v1 suites test

- Status: done
- Owner: planner
- Depends on: none
- Goal: Before any v1 code is deleted, every behavior that `crates/conduit-runtime/tests/e2e_runtime.rs` and `openssh_e2e.rs` cover only through `SessionManager` has an equivalent `TunnelManager` (or `ProxyManager` over a Tunnel) test.
- Done when: `cargo test -p conduit-runtime --locked --test e2e_tunnels` passes, and `## Evidence` has a table mapping each v1 e2e test name to the new test that covers it (or a reason it does not apply to v2).
- Pattern to follow: `crates/conduit-runtime/tests/e2e_runtime.rs` (loopback `russh` servers and harness) and `crates/conduit-runtime/src/tunnel_manager.rs` tests ~1668–2328 (driving `TunnelManager`)

## Context
- Gaps found when mapping (2026-11-29): no Tunnel test runs the OpenSSH engine; none checks MITM interception of real HTTPS traffic; none checks reconnect on the same listeners, the no-agent-channel guarantee, or isolation between concurrent Tunnels. Port forwards, security gates, host-key approval, and auth halts are partly covered by `tunnel_manager.rs` unit tests — reuse them rather than duplicating.
- The OpenSSH e2e tests need `/usr/bin/ssh`; keep the same skip condition `openssh_e2e.rs` uses today.
- New file: `crates/conduit-runtime/tests/e2e_tunnels.rs` (plus `tests/openssh_tunnels.rs` if the OpenSSH harness is easier to keep separate). Shared harness code moves into `crates/conduit-runtime/tests/support/mod.rs` only if both files need it.
- Do not delete the v1 e2e files here; phase-0003 does that.

## Scope
- In: `crates/conduit-runtime/tests/e2e_tunnels.rs`, `crates/conduit-runtime/tests/openssh_tunnels.rs`, `crates/conduit-runtime/tests/support/**`, `crates/conduit-runtime/Cargo.toml` (dev-dependencies only), `crates/conduit-runtime/DOX.md` (Verification lines only)
- Out: every `src/**` file, `e2e_runtime.rs`, `openssh_e2e.rs`

## Sub-tasks
1. [done] List every `#[tokio::test]` in `e2e_runtime.rs` and `openssh_e2e.rs` and, for each, the existing v2 test that already covers it (`git grep -n "fn " crates/conduit-runtime/src/tunnel_manager.rs crates/conduit-runtime/src/proxy_manager.rs src-tauri/tests/u2_tunnels_proxies.rs`), recording the table in `## Evidence` — done when: every v1 test row has a "covered by" or "needs port" value.
2. [done] Port each "needs port" russh test into `e2e_tunnels.rs` against `TunnelManager` — done when: `cargo test -p conduit-runtime --locked --test e2e_tunnels` passes.
3. [done] Port the OpenSSH-engine tests into `openssh_tunnels.rs` against a Tunnel using the OpenSSH engine, with the same skip-when-missing behavior — done when: `cargo test -p conduit-runtime --locked --test openssh_tunnels` passes locally (macOS has `/usr/bin/ssh`).
4. [done] Update the Verification lines of `crates/conduit-runtime/DOX.md` to name the new test targets — done when: `git grep -n e2e_tunnels crates/conduit-runtime/DOX.md` prints a line.

## Verify
```sh
cargo clippy -p conduit-runtime --all-targets --locked -- -D warnings
cargo test -p conduit-runtime --locked --test e2e_tunnels
cargo test -p conduit-runtime --locked --test openssh_tunnels
```

## Escalate when
- A v1 behavior has no v2 equivalent and it is unclear whether v2 should have it → stop, set Status: needs-human — reason: name the behavior and ask whether to drop it or add it.
- A port needs a change under `src/**` (a real v2 bug) → stop, set Status: needs-human — reason: describe the bug; fixing it is a plan change.

## Log
- begun by planner
- sub-task 1: no existing v2 test exercised a real russh/OpenSSH chain end to end for these behaviors (tunnel_manager.rs loopback tests cover single-hop approval/auth/forwards only), so every v1 e2e test was marked "needs port"
- sub-tasks 2-3: ported both suites one-to-one by converting the fixtures from SessionManager/SessionProfile to TunnelManager/Tunnel (scratch converter, not committed); test bodies unchanged except: Start All → two starts; vault unlock → Fixture::resume_locked (mirrors AppController::resume_locked_v2); RuntimeError → TunnelError; port ranges moved (e2e_tunnels 12000-19999, openssh_tunnels 10000-11999) so they never collide with the v1 suites still present until phase-0003
- concurrent_tunnels_stay_isolated first failed: v2 validate_tunnel refuses forward.enabled with ports (0,0) even when the reverse proxy is on (v1 accepted it); the test now switches the reverse-only Tunnel's forward proxy off, which is the v2 shape — judged a test-shape difference, not a runtime bug
- sub-task 4: conduit-runtime DOX.md Verification and Feature Map lines name the new suites
- closed by planner

## Evidence
- v1 → Tunnel coverage map (every v1 test has a same-named port):
  - e2e_runtime.rs → e2e_tunnels.rs: concurrent_sessions_stay_isolated → concurrent_tunnels_stay_isolated; port_forwards_carry_traffic_both_ways; reconnect_after_drop_recovers_on_the_same_listeners; security_gates_bad_password_halts_after_one_attempt; security_gates_unknown_host_key_waits_for_approval; security_gates_changed_host_key_halts; security_gates_locked_vault_holds_until_unlocked; hops_never_get_an_agent_channel_back_to_the_app; mitm_through_runtime_intercepts_https
  - openssh_e2e.rs → openssh_tunnels.rs: key_auth_carries_http_and_socks_with_stats_and_logs; password_auth_uses_the_askpass_worker; bad_password_needs_attention_with_zero_retries; changed_host_key_needs_attention_before_any_credential; stop_leaves_no_ssh_process; unknown_host_key_prompts_then_connects_after_approval; pin_without_key_text_prompts_and_is_upgraded_on_approval; reconnect_keeps_the_forward_listeners_bound; port_forwards_carry_traffic_both_ways
- `cargo clippy -p conduit-runtime --all-targets --locked -- -D warnings` → exit 0
- `cargo test -p conduit-runtime --locked --test e2e_tunnels` (macOS) → 9 passed (MITM test returns early off Linux, as in v1)
- `cargo test -p conduit-runtime --locked --test openssh_tunnels` (macOS, /usr/bin/ssh) → 9 passed
- `docker run rust:1-bookworm … cargo test -p conduit-runtime --locked --test e2e_tunnels` → 9 passed, MITM interception exercised for real
- `git grep -n e2e_tunnels crates/conduit-runtime/DOX.md` → 2 lines
