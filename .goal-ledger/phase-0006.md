# phase-0006 — IPC response fixtures type-checked by svelte-check in CI (M-04, part 2)

- Status: done
- Owner: executor
- Depends on: phase-0005
- Goal: When `CONDUIT_IPC_FIXTURES_DIR` is set, the three IPC dispatch tests write every successful non-null response to a TypeScript file in which each response `satisfies` its own command's type in `CommandResults`, `npm run check` type-checks those files, and CI's Linux Rust job runs that check.
- Done when: the `## Verify` block exits 0; `ls src-tauri/ui/src/lib/ipc-fixtures.*.generated.ts` lists `core`, `v2`, and `u4` after the fixture command; `git check-ignore -q src-tauri/ui/src/lib/ipc-fixtures.core.generated.ts` exits 0; `.github/workflows/ci.yml` contains the step named in sub-task 4.
- Pattern to follow: `src-tauri/src/commands.rs:851` (`Ipc::call`, which already records every response in `transcript`).

## Context
- Decided: fixtures are generated, not committed. Responses hold random UUIDs, ports, and timestamps, so a committed copy could never be compared for drift; type-checking a fresh copy can. The file is written only when the env var is set, so plain `cargo test` never writes into the source tree.
- The frontend CI job has no Rust toolchain, so the check runs in the `rust-and-e2e` job, Linux leg only, after the tests: generate, then `npm ci && npm run check`.
- Each fixture is written as `{ cmd: "x", result: <json> satisfies CommandResults["x"] }`, so every response gets an excess-property check against exactly its own command's type: a field Rust sends that TypeScript lacks is an error, and so is a required TypeScript field Rust does not send. Null responses (unit-returning commands) are skipped because `null` is not assignable to `void`.
- Rust is the source of truth. The planner's scratch run found no drift between the current responses and `types.ts`, so this phase changes no types; any error is a surprise to escalate.
- Never run `cargo fmt` in this repository.
- The planner pre-verified this phase in a scratch worktree on top of the earlier phases (clippy clean, its tests and the UI gates passed). The exact change is `/tmp/rcg-4b-patches/phase-0006.patch`. Each sub-task applies part of it with `git apply --include=<path>`; never hand-edit those files instead. If the patch file is missing or `git apply` reports an error, escalate.

## Scope
- In: `src-tauri/src/commands.rs` (only its `mod tests`), `src-tauri/ui/src/lib/types.ts` (only type fixes for fixture errors, none expected), `.gitignore`, `.github/workflows/ci.yml`, `DOX.md` (only the `### Verification` list), `src-tauri/ui/DOX.md` (only Local Contracts), `src-tauri/ui/dist/**` (rebuilt output, if a `types.ts` change alters it)
- Out: `src-tauri/ui/src/lib/api.ts`, `src-tauri/ui/src/lib/mock.ts`, `src-tauri/ui/src/lib/stores.svelte.ts`, `src-tauri/ui/src/lib/components/**`, every Rust file outside `commands.rs` tests, `.github/workflows/release.yml`

## Sub-tasks
1. [done] `.gitignore` entry for the generated fixtures: run `git apply --include=.gitignore /tmp/rcg-4b-patches/phase-0006.patch` — done when: `git check-ignore -q src-tauri/ui/src/lib/ipc-fixtures.core.generated.ts` exits 0.
2. [done] Fixture writer in the IPC tests (`results` field, `write_fixtures`, three calls): run `git apply --include=src-tauri/src/commands.rs /tmp/rcg-4b-patches/phase-0006.patch` — done when: `cargo test -p rusty-conduit-gui --lib --locked commands::tests::every_` passes and, run again with `CONDUIT_IPC_FIXTURES_DIR="$PWD/src-tauri/ui/src/lib"`, writes the three files.
3. [done] Generate and check: run `CONDUIT_IPC_FIXTURES_DIR="$PWD/src-tauri/ui/src/lib" cargo test -p rusty-conduit-gui --lib --locked commands::tests::every_` then `(cd src-tauri/ui && npm run check)`. The planner's scratch run found no drift, so expect 0 errors — done when: `npm run check` exits 0 with the three fixture files present.
4. [done] CI steps (Node setup and the IPC fixture check on Linux): run `git apply --include=.github/workflows/ci.yml /tmp/rcg-4b-patches/phase-0006.patch` — done when: `uv run -q --no-project --with pyyaml python3 -c "import yaml; yaml.safe_load(open('.github/workflows/ci.yml'))"` and `uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py` both exit 0.
5. [done] Docs: run `git apply --include=DOX.md --include=src-tauri/ui/DOX.md /tmp/rcg-4b-patches/phase-0006.patch` — done when: `git grep -n CONDUIT_IPC_FIXTURES_DIR -- DOX.md src-tauri/ui/DOX.md` shows both lines.

## Verify
```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test -p rusty-conduit-gui --locked
CONDUIT_IPC_FIXTURES_DIR="$PWD/src-tauri/ui/src/lib" cargo test -p rusty-conduit-gui --lib --locked commands::tests::every_
ls src-tauri/ui/src/lib/ipc-fixtures.core.generated.ts src-tauri/ui/src/lib/ipc-fixtures.v2.generated.ts src-tauri/ui/src/lib/ipc-fixtures.u4.generated.ts
(cd src-tauri/ui && npm run check && npm test && npm run build)
git check-ignore -q src-tauri/ui/src/lib/ipc-fixtures.core.generated.ts
uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py
git diff --exit-code -- src-tauri/ui/dist
```

## Escalate when
- `npm run check` reports any error in a fixture file → stop, set Status: needs-human — reason: paste the error and the fixture line it points at; do not change `types.ts` or any other file to make it pass.
- `npm run check` takes longer than 5 minutes or runs out of memory on the fixture files → stop, set Status: needs-human — reason: paste the timing or error.
- `scripts/validate-release-config.py` rejects the edited `ci.yml` → stop, set Status: needs-human — reason: paste its output.

- `/tmp/rcg-4b-patches/phase-0006.patch` is missing or `git apply` reports an error → stop, set Status: needs-human — reason: paste the `git apply` output; do not edit the files by hand.

## Log
- (append-only, one line per event)
- planner: replaced the per-file code instructions with the pre-verified patch. Design change found in the scratch run: a single `satisfies CommandFixture[]` only checked each result against the union of all result types (TypeScript did not narrow by `cmd`), so a drifted field present on another command's type would pass. Each fixture now carries its own `satisfies CommandResults["<cmd>"]`, and `CommandFixture` is not added. The planner confirmed an unknown field, a field from another type, a wrong field type, and a missing required field each fail `npm run check`, and that the current types have no drift.

## Evidence
- (append-only: command → observed result)
- sub-task 1: `git apply --include=.gitignore /tmp/rcg-4b-patches/phase-0006.patch` → applied cleanly; `git check-ignore -q src-tauri/ui/src/lib/ipc-fixtures.core.generated.ts` → exit 0
- sub-task 2: `git apply --include=src-tauri/src/commands.rs /tmp/rcg-4b-patches/phase-0006.patch` → applied cleanly; `cargo test -p rusty-conduit-gui --lib --locked commands::tests::every_` → 3 passed; 0 failed; with CONDUIT_IPC_FIXTURES_DIR set, wrote ipc-fixtures.{core,v2,u4}.generated.ts (all gitignored)
- sub-task 3: `CONDUIT_IPC_FIXTURES_DIR="$PWD/src-tauri/ui/src/lib" cargo test -p rusty-conduit-gui --lib --locked commands::tests::every_` then `(cd src-tauri/ui && npm run check)` → npm run check exit 0 (0 errors, 0 warnings), three fixture files present
- sub-task 4: `git apply --include=.github/workflows/ci.yml /tmp/rcg-4b-patches/phase-0006.patch` → applied cleanly; yaml.safe_load exit 0; validate-release-config.py → RELEASE_CONFIG_OK (exit 0)
- sub-task 5: `git apply --include=DOX.md --include=src-tauri/ui/DOX.md /tmp/rcg-4b-patches/phase-0006.patch` → applied cleanly; `git grep -n CONDUIT_IPC_FIXTURES_DIR -- DOX.md src-tauri/ui/DOX.md` → 2 lines (DOX.md:264, src-tauri/ui/DOX.md:14)
- Verify V1 `cargo clippy --workspace --all-targets --locked -- -D warnings` → exit 0
- Verify V2 `cargo test -p rusty-conduit-gui --locked` → exit 0 (169+6 passed; 0 failed)
- Verify V3 `CONDUIT_IPC_FIXTURES_DIR=... cargo test -p rusty-conduit-gui --lib --locked commands::tests::every_` → exit 0 (3 passed; 0 failed)
- Verify V4 `ls .../ipc-fixtures.{core,v2,u4}.generated.ts` → exit 0 (all three present)
- Verify V5 `(cd src-tauri/ui && npm run check && npm test && npm run build)` → exit 0
- Verify V6 `git check-ignore -q src-tauri/ui/src/lib/ipc-fixtures.core.generated.ts` → exit 0
- Verify V7 `uv run ... python3 scripts/validate-release-config.py` → RELEASE_CONFIG_OK (exit 0)
- Verify V8 `git diff --exit-code -- src-tauri/ui/dist` → exit 0 (dist unchanged, types-only)
