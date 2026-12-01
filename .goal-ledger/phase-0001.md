# phase-0001 — Tunnel start-mode pill reads Linked, Manual, or Auto

- Status: done
- Owner: executor
- Depends on: none
- Goal: The sidebar pill and the Tunnel editor header both show `Linked`, `Manual`, or `Auto` for a Tunnel's start mode.
- Done when: `grep -c '"Auto-start"' src-tauri/ui/src/lib/components/TunnelEditor.svelte` prints 0, `grep -c '? "Auto"' src-tauri/ui/src/lib/components/Sidebar.svelte` prints 1, and `## Verify` passes.
- Pattern to follow: `src-tauri/ui/src/lib/components/TunnelEditor.svelte:201-207` (the `startModeLabel` ternary) — copy its three-way shape into the sidebar.

## Context
- `TunnelStartMode` is `"linked" | { manual: { autostart: boolean } }` (`src-tauri/ui/src/lib/types.ts:620`). `autostart: true` is what the Keepalive tab calls "Start with the app".
- Today the sidebar (`Sidebar.svelte:227` and `:240-242`) only distinguishes linked vs not, so an autostart Tunnel shows "Manual". The editor header shows "Auto-start". The decided labels are exactly `Linked`, `Manual`, `Auto`.
- Decided pill tooltips: Linked → `Runs while a Proxy uses it` (unchanged), Manual → `Started by hand` (unchanged), Auto → `Starts with the app`.
- Project root: `/Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui`. Your shell may start elsewhere. Start EVERY shell command with `cd /Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui && `. The parent folder has its own completed ledger; ignore it. Never run `cargo fmt` or `npm install <pkg>`. Never amend a commit.
- `src-tauri/ui/dist/` is a tracked build output; regenerate it with `npm run build` and commit it with the source change.

## Scope
- In: `src-tauri/ui/src/lib/components/Sidebar.svelte`, `src-tauri/ui/src/lib/components/TunnelEditor.svelte`, `src-tauri/ui/dist/`
- Out: `src-tauri/ui/src/lib/components/KeepaliveTab.svelte` (its "Start manually" / "Start with the app" option text stays), every Rust file, `crates/conduit-tray/`, `stores.svelte.ts`, `types.ts`, DOX files

## Sub-tasks
1. [done] In `Sidebar.svelte`, replace the line `{@const linked = tunnel.profile.start_mode === "linked"}` with `{@const startMode = tunnel.profile.start_mode === "linked" ? "Linked" : tunnel.profile.start_mode.manual.autostart ? "Auto" : "Manual"}`, and replace the `<span class="mode-pill" ...>` element that follows (currently `title={linked ? "Runs while a Proxy uses it" : "Started by hand"}` and body `{linked ? "Linked" : "Manual"}`) with `<span class="mode-pill" title={startMode === "Linked" ? "Runs while a Proxy uses it" : startMode === "Auto" ? "Starts with the app" : "Started by hand"}>{startMode}</span>`. Make sure no other use of `linked` remains in that `{#each tunnels ...}` block — done when: `grep -n 'linked ?' src-tauri/ui/src/lib/components/Sidebar.svelte` prints nothing and `grep -c '{startMode}' src-tauri/ui/src/lib/components/Sidebar.svelte` prints 1.
2. [done] In `TunnelEditor.svelte` `startModeLabel`, change the string `"Auto-start"` to `"Auto"` — done when: `grep -c '"Auto-start"' src-tauri/ui/src/lib/components/TunnelEditor.svelte` prints 0.
3. [done] Run `cd src-tauri/ui && npm run check && npm test && npm run build` — done when: all three exit 0 (check reports 0 errors and 0 warnings).

## Verify
```sh
cd /Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui
test "$(grep -c '"Auto-start"' src-tauri/ui/src/lib/components/TunnelEditor.svelte)" = 0
test "$(grep -c '{startMode}' src-tauri/ui/src/lib/components/Sidebar.svelte)" = 1
(cd src-tauri/ui && npm run check && npm test && npm run build)
```

## Escalate when
- `npm run check` reports a type error or warning in `Sidebar.svelte` that the exact replacement above does not fix → stop, set Status: needs-human — reason: the exact svelte-check output.
- The sidebar markup at the cited lines does not match what sub-task 1 describes → stop, set Status: needs-human — reason: paste the current `{#each tunnels ...}` block.

## Log
- phase-0001 started as ongoing; committed ledger only (recovery point)
- sub-task 1 done: Sidebar.svelte now derives `startMode` (Linked/Auto/Manual) and renders a single `{startMode}` mode-pill with three-way tooltip; no `linked ?` remains
- sub-task 2 done: TunnelEditor.svelte `startModeLabel` now reads "Auto" instead of "Auto-start"
- sub-task 3 done: svelte-check 0/0, npm test 104 pass / 0 fail, npm run build succeeded
- Verify block passed (both grep assertions + check/test/build)

## Evidence
- `sed -n '225,246p' src-tauri/ui/src/lib/components/Sidebar.svelte` → shows `@const startMode` ternary and single `<span class="mode-pill" ...>{startMode}</span>`
- `grep -n 'linked ?' src-tauri/ui/src/lib/components/Sidebar.svelte` → empty (no matches)
- `grep -c '{startMode}' src-tauri/ui/src/lib/components/Sidebar.svelte` → 1
- `grep -c '"Auto-start"' src-tauri/ui/src/lib/components/TunnelEditor.svelte` → 0
- `(cd src-tauri/ui && npm run check && npm test && npm run build)` → check: 0 errors / 0 warnings; test: 104 pass / 0 fail; build: ✓ built in 402ms; VERIFY_BUILD_PASS
- Verify block re-run from project root → check1 PASS, check2 PASS, VERIFY_BUILD_PASS
