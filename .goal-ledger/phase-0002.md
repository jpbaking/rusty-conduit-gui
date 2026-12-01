# phase-0002 — Editors reopen on the tab last chosen for that kind

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: When the user switches from one saved Proxy to another, the Proxy editor opens on the tab the user last picked in a Proxy editor; the same for Tunnels, independently.
- Done when: `## Verify` passes.
- Pattern to follow: `src-tauri/ui/src/lib/stores.svelte.ts:239-240` (plain `$state` fields on the store class) for the new store fields.

## Context
- `App.svelte:186-187` and `:202-203` wrap `<ProxyEditor />` and `<TunnelEditor />` in `{#key store.selectedProxyId}` / `{#key store.selectedTunnelId}`, so each selection mounts a fresh editor and its local `activeTab` resets. The fix is to keep the last chosen tab on the store and seed `activeTab` from it.
- Decisions already made: one remembered tab per kind; kept in memory only (not persisted); recorded ONLY when the user picks a tab (mouse click or arrow-key navigation) — not when code changes the tab (quick actions, Route Tester, the MITM fallback effect); an unsaved new item (`selectedProxyId === NEW_SESSION_ID`, `selectedTunnelId === NEW_SESSION_ID`) opens on the default tab.
- ProxyEditor tabs are indexes into `TABS` (`ProxyEditor.svelte:67-75`; default `ROUTING_TAB` = 0). TunnelEditor tabs are string ids (`TabId`, `TunnelEditor.svelte:96-106`; default `"connection"`); the MITM tab is hidden when the Forward listener is off, and the existing `$effect` at `TunnelEditor.svelte:214-218` already falls back to `"proxy"` — leave that effect as it is.
- Project root: `/Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui`. Start EVERY shell command with `cd /Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui && `. The parent folder has its own completed ledger; ignore it. Never run `cargo fmt` or `npm install <pkg>`. Never amend a commit.
- `src-tauri/ui/dist/` is a tracked build output; regenerate it with `npm run build` and commit it with the source change.

- Snippet A (store fields):
  ```ts
  /** The Proxy editor tab the user last picked (an index into ProxyEditor's TABS). In memory only. */
  lastProxyTab = $state(0);
  /** The Tunnel editor tab id the user last picked. In memory only. */
  lastTunnelTab = $state("connection");
  ```
- Snippet B (ProxyEditor, replaces line 131):
  ```ts
  let activeTab = $state(store.selectedProxyId === NEW_SESSION_ID ? ROUTING_TAB : store.lastProxyTab);
  function pickTab(index: number) {
    activeTab = index;
    store.lastProxyTab = index;
  }
  ```
- Snippet C (TunnelEditor, replaces line 209):
  ```ts
  let activeTab = $state<TabId>(
    store.selectedTunnelId === NEW_SESSION_ID
      ? "connection"
      : (ALL_TABS.find((tab) => tab.id === store.lastTunnelTab)?.id ?? "connection"),
  );
  function pickTab(id: TabId) {
    activeTab = id;
    store.lastTunnelTab = id;
  }
  ```

## Scope
- In: `src-tauri/ui/src/lib/stores.svelte.ts`, `src-tauri/ui/src/lib/components/ProxyEditor.svelte`, `src-tauri/ui/src/lib/components/TunnelEditor.svelte`, `src-tauri/ui/dist/`
- Out: `App.svelte` (keep the `{#key}` blocks), `Sidebar.svelte`, every tab component (`*Tab.svelte`), every Rust file, DOX files

## Sub-tasks
1. [done] In `stores.svelte.ts`, directly below `selectedTunnelId = $state<TunnelId | null>(null);` (line 240), insert Snippet A — done when: `grep -c 'lastProxyTab = \$state(0);' src-tauri/ui/src/lib/stores.svelte.ts` and `grep -c 'lastTunnelTab = \$state("connection");' src-tauri/ui/src/lib/stores.svelte.ts` each print 1.
2. [done] In `ProxyEditor.svelte`: replace line 131 (`let activeTab = $state(ROUTING_TAB);`) with Snippet B; in `focusTab` replace `activeTab = index;` with `pickTab(index);`; change the tab button's `onclick={() => (activeTab = index)}` to `onclick={() => pickTab(index)}`; leave both other `activeTab = ROUTING_TAB;` lines (quick action, Route Tester) unchanged — done when: `grep -c 'pickTab(index)' src-tauri/ui/src/lib/components/ProxyEditor.svelte` prints 2 and `grep -c 'activeTab = ROUTING_TAB;' src-tauri/ui/src/lib/components/ProxyEditor.svelte` prints 2.
3. [done] In `TunnelEditor.svelte`: replace line 209 (`let activeTab = $state<TabId>("connection");`) with Snippet C; in `focusTab` replace `activeTab = id;` with `pickTab(id);`; change the tab button's `onclick={() => (activeTab = tab.id)}` to `onclick={() => pickTab(tab.id)}`; leave the MITM fallback `$effect` (`activeTab = "proxy";`) unchanged — done when: `grep -c 'pickTab(' src-tauri/ui/src/lib/components/TunnelEditor.svelte` prints 3 and `grep -c 'activeTab = "proxy";' src-tauri/ui/src/lib/components/TunnelEditor.svelte` prints 1.
4. [done] Run `cd src-tauri/ui && npm run check && npm test && npm run build` — done when: all three exit 0 (check reports 0 errors and 0 warnings).

## Verify` passes.
- Pattern to follow: `src-tauri/ui/src/lib/stores.svelte.ts:239-240` (plain `$state` fields on the store class) for the new store fields.

## Context
- `App.svelte:186-187` and `:202-203` wrap `<ProxyEditor />` and `<TunnelEditor />` in `{#key store.selectedProxyId}` / `{#key store.selectedTunnelId}`, so each selection mounts a fresh editor and its local `activeTab` resets. The fix is to keep the last chosen tab on the store and seed `activeTab` from it.
- Decisions already made: one remembered tab per kind; kept in memory only (not persisted); recorded ONLY when the user picks a tab (mouse click or arrow-key navigation) — not when code changes the tab (quick actions, Route Tester, the MITM fallback effect); an unsaved new item (`selectedProxyId === NEW_SESSION_ID`, `selectedTunnelId === NEW_SESSION_ID`) opens on the default tab.
- ProxyEditor tabs are indexes into `TABS` (`ProxyEditor.svelte:67-75`; default `ROUTING_TAB` = 0). TunnelEditor tabs are string ids (`TabId`, `TunnelEditor.svelte:96-106`; default `"connection"`); the MITM tab is hidden when the Forward listener is off, and the existing `$effect` at `TunnelEditor.svelte:214-218` already falls back to `"proxy"` — leave that effect as it is.
- Project root: `/Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui`. Start EVERY shell command with `cd /Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui && `. The parent folder has its own completed ledger; ignore it. Never run `cargo fmt` or `npm install <pkg>`. Never amend a commit.
- `src-tauri/ui/dist/` is a tracked build output; regenerate it with `npm run build` and commit it with the source change.

## Scope
- In: `src-tauri/ui/src/lib/stores.svelte.ts`, `src-tauri/ui/src/lib/components/ProxyEditor.svelte`, `src-tauri/ui/src/lib/components/TunnelEditor.svelte`, `src-tauri/ui/dist/`
- Out: `App.svelte` (keep the `{#key}` blocks), `Sidebar.svelte`, every tab component (`*Tab.svelte`), every Rust file, DOX files

## Sub-tasks
1. [done] In `stores.svelte.ts`, directly below `selectedTunnelId = $state<TunnelId | null>(null);` (line 240), add exactly:
   ```ts
   /** The Proxy editor tab the user last picked (an index into ProxyEditor's TABS). In memory only. */
   lastProxyTab = $state(0);
   /** The Tunnel editor tab id the user last picked. In memory only. */
   lastTunnelTab = $state("connection");
   ```
   — done when: `grep -c 'lastProxyTab = \$state(0);' src-tauri/ui/src/lib/stores.svelte.ts` and `grep -c 'lastTunnelTab = \$state("connection");' src-tauri/ui/src/lib/stores.svelte.ts` each print 1.
2. [done] In `ProxyEditor.svelte`: change line 131 to `let activeTab = $state(store.selectedProxyId === NEW_SESSION_ID ? ROUTING_TAB : store.lastProxyTab);`; directly below the `panelId` line add
   ```ts
   function pickTab(index: number) {
     activeTab = index;
     store.lastProxyTab = index;
   }
   ```
   then in `focusTab` replace `activeTab = index;` with `pickTab(index);`, and change the tab button's `onclick={() => (activeTab = index)}` to `onclick={() => pickTab(index)}`. Do not change the other `activeTab = ROUTING_TAB;` assignments (quick action and Route Tester) — done when: `grep -c 'pickTab(index)' src-tauri/ui/src/lib/components/ProxyEditor.svelte` prints 2 and `grep -c 'activeTab = ROUTING_TAB;' src-tauri/ui/src/lib/components/ProxyEditor.svelte` prints 2.
3. [done] In `TunnelEditor.svelte`: change line 209 to
   ```ts
   let activeTab = $state<TabId>(
     store.selectedTunnelId === NEW_SESSION_ID
       ? "connection"
       : (ALL_TABS.find((tab) => tab.id === store.lastTunnelTab)?.id ?? "connection"),
   );
   ```
   directly below the `panelId` line add
   ```ts
   function pickTab(id: TabId) {
     activeTab = id;
     store.lastTunnelTab = id;
   }
   ```
   then in `focusTab` replace `activeTab = id;` with `pickTab(id);`, and change the tab button's `onclick={() => (activeTab = tab.id)}` to `onclick={() => pickTab(tab.id)}`. Leave the MITM fallback `$effect` (`activeTab = "proxy";`) unchanged — done when: `grep -c 'pickTab(' src-tauri/ui/src/lib/components/TunnelEditor.svelte` prints 3 (definition plus two calls) and `grep -c 'activeTab = "proxy";' src-tauri/ui/src/lib/components/TunnelEditor.svelte` prints 1.
4. [done] Run `cd src-tauri/ui && npm run check && npm test && npm run build` — done when: all three exit 0 (check reports 0 errors and 0 warnings).

## Verify
```sh
cd /Users/j.baking/Workspace/rusty-conduit-series/rusty-conduit-gui
test "$(grep -c 'lastProxyTab = \$state(0);' src-tauri/ui/src/lib/stores.svelte.ts)" = 1
test "$(grep -c 'lastTunnelTab = \$state("connection");' src-tauri/ui/src/lib/stores.svelte.ts)" = 1
test "$(grep -c 'pickTab(index)' src-tauri/ui/src/lib/components/ProxyEditor.svelte)" = 2
test "$(grep -c 'pickTab(' src-tauri/ui/src/lib/components/TunnelEditor.svelte)" = 3
(cd src-tauri/ui && npm run check && npm test && npm run build)
```

## Escalate when
- svelte-check warns `state_referenced_locally` (or any other warning) on the new `$state(...)` initialisers and the code as written above is in place → stop, set Status: needs-human — reason: the exact warning text and line.
- `focusTab` or the tab button `onclick` in either editor does not look like the lines quoted above → stop, set Status: needs-human — reason: paste the current code.

## Log
- (append-only, one line per event)

## Evidence
- `grep -c 'lastProxyTab = \$state(0);' src-tauri/ui/src/lib/stores.svelte.ts` → 1; `grep -c 'lastTunnelTab = \$state("connection");' src-tauri/ui/src/lib/stores.svelte.ts` → 1 (inserted below `selectedTunnelId`, 4-space indent)
- ProxyEditor.svelte: line 131 seeded from `store.lastProxyTab` (new-session guard), `pickTab(index)` added below `panelId`, `focusTab` calls `pickTab(index)`, tab button `onclick={() => pickTab(index)}`; the two `activeTab = ROUTING_TAB;` (quick-action effect, openRouteTester) left unchanged. `grep -c 'pickTab(index)'` → 2; `grep -c 'activeTab = ROUTING_TAB;'` → 2
- TunnelEditor.svelte: line 209 seeded from `store.lastTunnelTab` via `ALL_TABS.find(...)?.id ?? "connection"` (new-session guard), `pickTab(id)` added below `panelId`, `focusTab` calls `pickTab(id)`, tab button `onclick={() => pickTab(tab.id)`; MITM fallback `$effect` (`activeTab = "proxy";`) left unchanged. `grep -c 'pickTab('` → 3; `grep -c 'activeTab = "proxy";'` → 1
- Verify block from project root: all four `test` assertions passed; `(cd src-tauri/ui && npm run check && npm test && npm run build)` → svelte-check 0 errors/0 warnings, npm test 104 pass/0 fail, vite build succeeded (new hashed dist assets `dist-js-VGZLm26C.js`, `index-BfbjyVSr.js`; old hashed assets removed). Exit 0 throughout.
