# phase-0001 — Pin @tauri-apps/cli 2.12.6 as a UI dev dependency

- Status: done
- Owner: executor
- Depends on: none
- Goal: Add `"@tauri-apps/cli": "2.12.6"` to `devDependencies` in `src-tauri/ui/package.json`, with the matching `package-lock.json` entries, exactly as the planner pre-verified them.
- Done when: `git diff --exit-code ba4cf8fefcda115d43c4b7fca82989f5cf6c5487 -- src-tauri/ui/package.json src-tauri/ui/package-lock.json` exits 0 and `src-tauri/ui/node_modules/.bin/tauri --version` prints `tauri-cli 2.12.6`.
- Pattern to follow: none (the patch is the whole change)

## Context
- The planner ran `npm install --save-dev --save-exact @tauri-apps/cli@2.12.6` in a scratch worktree and saved the result as `/tmp/f12-patches/gui-f11-npm.patch`. Apply that patch; do not run `npm install <package>` yourself, because a fresh resolution could change other lockfile entries.
- `ba4cf8fefcda115d43c4b7fca82989f5cf6c5487` is the planner's scratch commit; it is in this repository's object database, so `git diff <that sha>` works here.
- `src-tauri/ui/node_modules/` is gitignored. `npm ci` rewrites it; that is expected.
- Project root: `/Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui`. Your shell may start in the parent folder `rusty-conduit-series`, which has its own completed ledger that you must ignore. Start EVERY shell command with `cd /Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui && `. Never run `cargo fmt` in this repository.
- Never amend a commit. Append new lines at the END of each `## Log`.

## Scope
- In: `src-tauri/ui/package.json`, `src-tauri/ui/package-lock.json`
- Out: `.github/`, `docs/`, `DOX.md` (phase-0002), `src-tauri/ui/dist/`, every Rust file, `Cargo.toml`, `Cargo.lock`

## Sub-tasks
1. [done] Run `git apply /tmp/f12-patches/gui-f11-npm.patch` — done when: it exits 0 and `git status --porcelain` lists exactly ` M src-tauri/ui/package-lock.json` and ` M src-tauri/ui/package.json` (plus `.goal-ledger/` files).
2. [done] Run `cd src-tauri/ui && npm ci` — done when: it exits 0.
3. [done] Run `src-tauri/ui/node_modules/.bin/tauri --version` from the project root — done when: it prints exactly `tauri-cli 2.12.6`.
4. [done] Run `cd src-tauri/ui && npm run check && npm test && npm run build`, then `git diff --exit-code -- src-tauri/ui/dist` from the project root — done when: all exit 0.

## Verify
```sh
git diff --exit-code ba4cf8fefcda115d43c4b7fca82989f5cf6c5487 -- src-tauri/ui/package.json src-tauri/ui/package-lock.json
src-tauri/ui/node_modules/.bin/tauri --version | grep -qx 'tauri-cli 2.12.6'
git diff --exit-code -- src-tauri/ui/dist
```

## Escalate when
- `git apply` fails or reports a conflict → stop, set Status: needs-human — reason: the exact `git apply` output. Do not edit `package.json` or the lockfile by hand.
- `npm ci` fails (network, registry, or integrity error) → stop, set Status: needs-human — reason: the last 30 lines of its output.
- `npm run build` changes any file under `src-tauri/ui/dist/` → stop, set Status: needs-human — reason: `git status --porcelain -- src-tauri/ui/dist`.

## Log
- (append-only, one line per event)
- 2026-11-30: applied /tmp/f12-patches/gui-f11-npm.patch; git status --porcelain lists M src-tauri/ui/package-lock.json and M src-tauri/ui/package.json (plus .goal-ledger/ files)
- 2026-11-30: ran cd src-tauri/ui && npm ci; exit 0; added 52 packages, audited 53 packages, 0 vulnerabilities
- 2026-11-30: ran src-tauri/ui/node_modules/.bin/tauri --version from project root; prints exactly tauri-cli 2.12.6
- 2026-11-30: ran cd src-tauri/ui && npm run check && npm test && npm run build; all exit 0 (check: 0 errors/0 warnings; test: 103 pass/0 fail; build: vite built OK); git diff --exit-code -- src-tauri/ui/dist → exit 0

## Evidence
- (append-only: command → observed result)
- git apply /tmp/f12-patches/gui-f11-npm.patch → exit 0; git status --porcelain → M .goal-ledger/phase-0001.md, M src-tauri/ui/package-lock.json, M src-tauri/ui/package.json
- cd src-tauri/ui && npm ci → exit 0; added 52 packages, audited 53 packages, 0 vulnerabilities
- src-tauri/ui/node_modules/.bin/tauri --version → prints exactly tauri-cli 2.12.6
- cd src-tauri/ui && npm run check && npm test && npm run build → all exit 0 (check: 0 errors/0 warnings; test: 103 pass/0 fail; build: vite built OK); git diff --exit-code -- src-tauri/ui/dist → exit 0
- ## Verify: git diff --exit-code ba4cf8fefcda115d43c4b7fca82989f5cf6c5487 -- src-tauri/ui/package.json src-tauri/ui/package-lock.json → exit 0; src-tauri/ui/node_modules/.bin/tauri --version | grep -qx 'tauri-cli 2.12.6' → exit 0; git diff --exit-code -- src-tauri/ui/dist → exit 0
