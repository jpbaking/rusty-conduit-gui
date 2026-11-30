# phase-0002 — Build release bundles with the npm Tauri CLI; update the runbook and DOX

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: Make `release.yml` stop compiling `tauri-cli` and build bundles with `src-tauri/ui/node_modules/.bin/tauri`, and update `docs/RELEASING.md` and the `Release packaging` Feature Map entry in `DOX.md` to match, exactly as the planner pre-verified them.
- Done when: `git diff --exit-code ba4cf8fefcda115d43c4b7fca82989f5cf6c5487 -- .github docs DOX.md` exits 0 and the `## Verify` commands exit 0.
- Pattern to follow: none (the patch is the whole change)

## Context
- The patch `/tmp/f12-patches/gui-f11-workflow-docs.patch` removes the `TAURI_CLI_VERSION` env and the `Install Tauri CLI` step, renames the cache step, and replaces both `cargo tauri build` calls in `release.yml` and the three in `docs/RELEASING.md`. `npm ci` in the existing `Build frontend` step now installs the CLI.
- actionlint reports two SC2086 notes in `release.yml` that were already on `main` (intentional word splitting of `$RUST_TARGETS` and `$STAGE_ARGS`); `## Verify` ignores SC2086 for that reason. Do not "fix" them.
- `ba4cf8fefcda115d43c4b7fca82989f5cf6c5487` is the planner's scratch commit in this repository's object database.
- Project root: `/Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui`. Start EVERY shell command with `cd /Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui && ` and ignore the parent folder's ledger. Never run `cargo fmt`.
- Never amend a commit. Append new lines at the END of each `## Log`.

## Scope
- In: `.github/workflows/release.yml`, `docs/RELEASING.md`, `DOX.md`
- Out: `.github/workflows/ci.yml`, `src-tauri/`, `scripts/`, `Cargo.toml`, `Cargo.lock`, and every other file

## Sub-tasks
1. [done] Run `git apply /tmp/f12-patches/gui-f11-workflow-docs.patch` — done when: it exits 0 and `git status --porcelain -- .github docs DOX.md` lists exactly ` M .github/workflows/release.yml`, ` M DOX.md`, and ` M docs/RELEASING.md`.
2. [done] Run `git diff --exit-code ba4cf8fefcda115d43c4b7fca82989f5cf6c5487 -- .github docs DOX.md src-tauri/ui/package.json src-tauri/ui/package-lock.json` — done when: it exits 0 with no output.
3. [done] Run `uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py` — done when: it prints `RELEASE_CONFIG_OK` and exits 0.
4. [done] Run the actionlint command from `## Verify` — done when: it exits 0 with no output.
5. [done] Run `git grep -n -e 'cargo tauri' -e 'tauri-cli' -e 'TAURI_CLI' -- .github docs DOX.md` — done when: it prints nothing (exit 1 means no match, which is the pass case).

## Verify
```sh
git diff --exit-code ba4cf8fefcda115d43c4b7fca82989f5cf6c5487 -- .github docs DOX.md src-tauri/ui/package.json src-tauri/ui/package-lock.json
uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py
docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:1.7.7 -ignore 'label "windows-11-arm" is unknown' -ignore SC2086 .github/workflows/*.yml
! git grep -n -e 'cargo tauri' -e 'tauri-cli' -e 'TAURI_CLI' -- .github docs DOX.md
```

## Escalate when
- `git apply` fails or reports a conflict → stop, set Status: needs-human — reason: the exact `git apply` output. Do not edit the files by hand.
- `validate-release-config.py` or actionlint reports anything → stop, set Status: needs-human — reason: its full output.

## Log
- (append-only, one line per event)
- 2026-11-30: applied /tmp/f12-patches/gui-f11-workflow-docs.patch; git status --porcelain -- .github docs DOX.md lists M .github/workflows/release.yml, M DOX.md, M docs/RELEASING.md
- 2026-11-30: ran git diff --exit-code ba4cf8fefcda115d43c4b7fca82989f5cf6c5487 -- .github docs DOX.md src-tauri/ui/package.json src-tauri/ui/package-lock.json; exit 0, no output
- 2026-11-30: ran uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py; prints RELEASE_CONFIG_OK, exit 0
- 2026-11-30: ran docker actionlint on .github/workflows/*.yml; exit 0, no output
- 2026-11-30: ran git grep -n -e 'cargo tauri' -e 'tauri-cli' -e 'TAURI_CLI' -- .github docs DOX.md; exit 1, no output (pass: no matches)

## Evidence
- (append-only: command → observed result)
- git apply /tmp/f12-patches/gui-f11-workflow-docs.patch → exit 0; git status --porcelain -- .github docs DOX.md → M .github/workflows/release.yml, M DOX.md, M docs/RELEASING.md
- git diff --exit-code ba4cf8fefcda115d43c4b7fca82989f5cf6c5487 -- .github docs DOX.md src-tauri/ui/package.json src-tauri/ui/package-lock.json → exit 0, no output
- uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py → prints RELEASE_CONFIG_OK, exit 0
- docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:1.7.7 -ignore 'label "windows-11-arm" is unknown' -ignore SC2086 .github/workflows/*.yml → exit 0, no output
- git grep -n -e 'cargo tauri' -e 'tauri-cli' -e 'TAURI_CLI' -- .github docs DOX.md → exit 1, no output (pass: no matches)
- ## Verify: git diff --exit-code ba4cf8fefcda115d43c4b7fca82989f5cf6c5487 -- .github docs DOX.md src-tauri/ui/package.json src-tauri/ui/package-lock.json → exit 0; uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py → RELEASE_CONFIG_OK, exit 0; docker run --rm -v "$PWD:/repo" --workdir /repo rhysd/actionlint:1.7.7 -ignore 'label "windows-11-arm" is unknown' -ignore SC2086 .github/workflows/*.yml → exit 0; ! git grep -n -e 'cargo tauri' -e 'tauri-cli' -e 'TAURI_CLI' -- .github docs DOX.md → exit 0 (pass: no matches)
