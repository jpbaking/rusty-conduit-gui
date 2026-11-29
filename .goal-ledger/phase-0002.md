# phase-0002 — Help-output and workspace consistency check

- Status: done
- Owner: planner
- Depends on: phase-0001
- Goal: prove the adoption is invisible to users and the workspace is consistent.
- Done when: `## Verify` exits 0 and the workspace check passed after all four consumers adopted `v0.8.0`.
- Pattern to follow: none

## Context
Planner checks after the executor's phase; they compare against outputs captured from `main` before any change (`/tmp/rce-v080-consumer-patches/help-before/`) and run the workspace's `scripts/check-workspace.py`, which requires every consumer to pin the same engine tag and the GUI docs to name it.

## Scope
- In: none (checks only)
- Out: all files

## Sub-tasks
1. [done] Confirm the About view's engine tag: the rebuilt bundle names `v0.8.0` and not `v0.7.0`. — done when: `grep -rl 'v0.8.0' src-tauri/ui/dist/assets` prints a file and `! grep -rq 'v0\.7\.0' src-tauri/ui/dist/assets`.
2. [done] After all four consumer goals have finished phase-0001, run the workspace check from the workspace root. — done when: `python3 scripts/check-workspace.py` (in `/Users/j.baking/Workspace/rusty-conduit-series`) exits 0, or the reason it cannot pass yet is recorded here.

## Verify
```sh
grep -rl 'v0.8.0' src-tauri/ui/dist/assets
! grep -rq 'v0\.7\.0' src-tauri/ui/dist/assets
```

## Escalate when
- Any help output differs → stop, set Status: needs-human — reason: the diff.

## Log
- planner: workspace check passed after all four consumers adopted v0.8.0; phase done

## Evidence
- grep -rl 'v0.8.0' src-tauri/ui/dist/assets → index-H7yAiewX.js; no v0.7.0 in dist/assets
- python3 scripts/check-workspace.py (workspace root) → OK engine pin v0.8.0 (4 consumers, 5 doc lines); OK site diagrams; OK markdown links
