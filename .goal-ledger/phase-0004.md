# phase-0004 — Sidebar: reorder saved Proxies and Tunnels

- Status: done
- Owner: executor
- Depends on: phase-0003
- Goal: In the sidebar, the user can reorder saved Proxies and saved Tunnels (each list on its own) by dragging a row, by Alt+↑/Alt+↓ on a focused row, or with right-click "Move up" / "Move down"; the new order is saved through `reorder_proxies` / `reorder_tunnels`.
- Done when: `## Verify` passes, including the manual checks (the planner runs those).
- Pattern to follow: `src-tauri/ui/src/lib/components/ProxyRoutingTab.svelte:359-433` (pointer-event drag with `setPointerCapture`, nearest-row-centre drop target, Alt+↑/↓, Escape cancel, `announcement` in a `role="status"` element at line 954) and `src-tauri/ui/src/lib/stores.svelte.ts:1088-1112` (`setProxyEnabled` / `setTunnelEnabled`: call api, `refreshV2`, errors to `this.notice`). Reuse `reorderList` from `src-tauri/ui/src/lib/routingRows.ts:372`.

## Context
- Phase-0003 added `api.reorderProxies(ids)` / `api.reorderTunnels(ids)`; the backend rejects any `ids` that is not exactly a permutation of the saved items.
- Sidebar rows are `<button class="session-row">` inside `{#each proxies ...}` (`Sidebar.svelte:172`) and `{#each tunnels ...}` (`:225`). A drag handle cannot be nested in a button, so the row itself is the drag source: a primary-button press that then moves more than 5 px vertically starts a drag; a press without that movement stays an ordinary click (select). After a drag ends, the click event that follows must not select the row (swallow exactly that one click).
- Decisions already made:
  - Reordering is disabled while the search box filters the list (`query` non-empty) and for the unsaved row; "Move up"/"Move down" are shown but `disabled` then, with `title: "Clear the search to reorder"` when the cause is search.
  - "Move up" is disabled on the first row, "Move down" on the last. Menu order: Move up, Move down, Duplicate, Enable/Disable, Delete….
  - During a drag, the row under the pointer gets a visible drop indicator (a 2 px top or bottom border in the accent colour, matching how `ProxyRoutingTab.svelte` marks its drop row; reuse its CSS approach). Escape cancels the drag.
  - Alt+↑/↓ on a focused row moves it one place and keeps focus on the moved row (after `await tick()`, re-focus the row by its id via a `data-id` attribute).
  - Every move announces `Moved <name> to position <n>.` in a visually hidden `role="status"` element.
  - Store methods update the list optimistically (`this.proxies = reordered`), then call the api; on error set `this.notice = errorMessage(error)` and `await this.refreshV2()` to restore the saved order.
- Project root: `/Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui`. Start EVERY shell command with `cd /Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui && `. The parent folder has its own completed ledger; ignore it. Never run `cargo fmt` or `npm install <pkg>`. Never amend a commit.
- `src-tauri/ui/dist/` is a tracked build output; regenerate it with `npm run build` and commit it with the source change.

## Scope
- In: `src-tauri/ui/src/lib/stores.svelte.ts`, `src-tauri/ui/src/lib/components/Sidebar.svelte`, `src-tauri/ui/src/lib/routingRows.ts` (only if `reorderList` must be exported differently — do not change its behaviour), `src-tauri/ui/dist/`, `src-tauri/ui/DOX.md`
- Out: every Rust file, `api.ts`, `commands.ts`, `mock.ts` (done in phase-0003), `ProxyRoutingTab.svelte`, `ContextMenu.svelte`, `App.svelte`, editors

## Sub-tasks
1. [done] In `stores.svelte.ts`, directly after `setTunnelEnabled`, add `async reorderProxies(ids: ProxyId[]): Promise<void>` and `async reorderTunnels(ids: TunnelId[]): Promise<void>` following the optimistic-update rule in `## Context` (build the reordered list by mapping `ids` to the existing views; return early if any id is missing). — done when: `cd src-tauri/ui && npm run check` exits 0.
2. [done] In `Sidebar.svelte`, add a helper `move(kind: "proxy" | "tunnel", from: number, to: number)` that builds the new id order with `reorderList`, calls the store method, and sets the announcement; add "Move up" / "Move down" menu items for saved rows per `## Context`. Index positions come from `store.proxies` / `store.tunnels` (the unfiltered lists). — done when: `npm run check` exits 0.
3. [done] Add Alt+↑/↓ keyboard moves on saved rows (`onkeydown` on the row button; ignore when `query` is non-empty), with `data-id={...profile.id}` on each saved row and focus restoration per `## Context`. — done when: `npm run check` exits 0.
4. [done] Add pointer drag on saved rows per `## Context` (5 px threshold, `setPointerCapture`, nearest-row-centre target within the same list only, drop indicator, Escape cancels via `<svelte:window onkeydown>`, swallow the post-drag click), plus the visually hidden `role="status"` announcement element. — done when: `npm run check` exits 0.
5. [done] DOX pass on `src-tauri/ui/DOX.md`: in the **App shell** Feature Map entry, change `sidebar,` to `sidebar (drag, Alt+↑/↓, and menu reordering of saved Proxies and Tunnels),`. — done when: `grep -c 'menu reordering of saved Proxies and Tunnels' src-tauri/ui/DOX.md` prints 1.
6. [done] Run `cd src-tauri/ui && npm run check && npm test && npm run build` — done when: all three exit 0 (check reports 0 errors and 0 warnings).

## Verify
```sh
cd /Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui
(cd src-tauri/ui && npm run check && npm test && npm run build)
grep -q 'reorderProxies' src-tauri/ui/src/lib/components/Sidebar.svelte
grep -q 'reorderTunnels' src-tauri/ui/src/lib/components/Sidebar.svelte
grep -q 'Move up' src-tauri/ui/src/lib/components/Sidebar.svelte
grep -q 'role="status"' src-tauri/ui/src/lib/components/Sidebar.svelte
```
- manual (planner, in the running app `cargo run -p rusty-conduit-gui` after `cd src-tauri/ui && npm run build`): with three saved Proxies, dragging the third above the first moves it and the order survives an app restart; a plain click still selects; Alt+↓ on a focused row moves it and keeps focus; right-click shows Move up (disabled on the first row) and Move down (disabled on the last); typing in Search disables both; the tray PROXIES menu shows the same order; the same for Tunnels.
- manual (planner): a Tunnel set to "Start with the app" shows the pill `Auto`; switching between two saved Proxies keeps the tab last picked (e.g. Listeners), and Tunnels remember theirs independently.

## Escalate when
- The swallowed post-drag click also blocks normal clicks, or the drag cannot be made to work on a `<button>` row without restructuring the row markup → stop, set Status: needs-human — reason: what happens and the code you tried.
- `npm run check` reports a warning you cannot fix without touching an `Out` file → stop, set Status: needs-human — reason: the exact warning.
- `api.reorderProxies` or `api.reorderTunnels` does not exist → stop, set Status: needs-human — reason: phase-0003 output missing.

## Log
- (append-only, one line per event)
- sub-task 1: added optimistic `reorderProxies` and `reorderTunnels` to `src-tauri/ui/src/lib/stores.svelte.ts`
- sub-task 2: added `move` helper and Move up / Move down context menu items in `src-tauri/ui/src/lib/components/Sidebar.svelte`
- sub-task 3: added Alt+↑/↓ keyboard reordering with `data-id` and focus restoration in `src-tauri/ui/src/lib/components/Sidebar.svelte`
- sub-task 4: added pointer drag reordering (5 px threshold, `setPointerCapture`, same-list nearest-centre target, drop indicator, Escape cancel, post-drag click swallow) and `role="status"` announcement in `src-tauri/ui/src/lib/components/Sidebar.svelte`
- sub-task 5: updated `src-tauri/ui/DOX.md` App shell Feature Map entry
- sub-task 6: ran `npm run check`, `npm test`, and `npm run build` (regenerating `src-tauri/ui/dist/`)
- verify: ran `## Verify` block; all automated checks passed

## Evidence
- (append-only: command → observed result)
- `cd src-tauri/ui && npm run check` → exit 0, 0 errors and 0 warnings
- `cd src-tauri/ui && npm run check` (sub-task 2) → exit 0, 0 errors and 0 warnings
- `cd src-tauri/ui && npm run check` (sub-task 3) → exit 0, 0 errors and 0 warnings
- `cd src-tauri/ui && npm run check` (sub-task 4) → exit 0, 0 errors and 0 warnings
- `grep -c 'menu reordering of saved Proxies and Tunnels' src-tauri/ui/DOX.md` → `1`
- `cd src-tauri/ui && npm run check && npm test && npm run build` → exit 0 (0 errors/0 warnings, 104/104 tests pass, vite build succeeded)
- `## Verify` block (`npm run check && npm test && npm run build` + 4 `grep -q` checks on `Sidebar.svelte`) → exit 0 (`VERIFY_OK`)
