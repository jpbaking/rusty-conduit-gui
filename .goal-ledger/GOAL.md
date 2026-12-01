# GOAL — Sidebar and editor UX: start-mode pills, remembered tabs, reorderable lists

## Goal
- Goal ID: 20261201-sidebar-ux
- Outcome: The Tunnel start-mode pill reads Linked, Manual, or Auto; switching between saved Proxies (or Tunnels) keeps the editor tab the user last chose for that kind; and the user can reorder saved Proxies and Tunnels in the sidebar (drag, Alt+↑/↓, or the right-click menu), with the order saved in `config.json` and followed by the tray.
- Done when: Full verification exits 0, and a manual check in the running app confirms all three behaviours (listed in phase-0004 `## Verify`).
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0004

## Execution
- Execution mode: delegated
- Planner tier: Claude Code (Claude Fable 5), this session
- Executor tier: via the herdr-subagent skill — opencode (configured default, the local 35B model) for phase-0001 and phase-0002; agy `--model gemini-4-neon-medium` for phase-0003 and phase-0004
- Full verification: cd src-tauri/ui && npm run check && npm test && npm run build && cd ../.. && git diff --exit-code -- src-tauri/ui/dist && cargo clippy -p rusty-conduit-gui --all-targets -- -D warnings && cargo test -p rusty-conduit-gui

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261201-sidebar-ux
- Baseline commit: ad25580006fc223efb9457385846f36fab14a862
- Starting upstream at start: origin/main@ad25580006fc223efb9457385846f36fab14a862
- Work upstream at start: none

## Phases
- [done] phase-0001 — Tunnel start-mode pill reads Linked, Manual, or Auto
- [done] phase-0002 — Editors reopen on the tab last chosen for that kind
- [done] phase-0003 — Backend: reorder_proxies and reorder_tunnels commands; tray follows saved order
- [done] phase-0004 — Sidebar: reorder saved Proxies and Tunnels

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Full verification exited 0 (svelte-check 0/0, npm test 104 pass, build with dist unchanged, clippy -D warnings clean, cargo test -p rusty-conduit-gui 173+6 pass)
- Blockers: none

## Review
- Reviewed by: Claude Code (Claude Fable 5), planner
- Verification result: pass — Full verification exited 0; manual in-app checks (phase-0004 ## Verify) not yet run, left to the user
- Diff reviewed: ad25580006fc223efb9457385846f36fab14a862..HEAD, source read in full per phase (dist is generated and verified by rebuild); all changed paths inside phase scopes; 14 commits, all with Goal-ID
- Findings: none blocking. Nit: after Escape cancels a drag, if the pointer is then released somewhere that produces no click, the next real click on a sidebar row is swallowed once (Sidebar.svelte endDrag/onRowClick)

## Log
- created ledger with 4 phases
- planner finding: sidebar order is the order of `AppConfig.proxies` / `AppConfig.tunnels` in `config.json` (`list_proxies` / `list_tunnels` return it unsorted). Reordering permutes those Vecs; no new field is needed.
- planner finding (backend impact of order): Start All (`start_all_v2`) starts items in saved order, which only matters if two enabled items clash on a port (saving already flags conflicts); autostart sorts by name and is unaffected; runtime snapshots sort by name and are unaffected; TOML/backup export follows saved order. The tray currently sorts by name (`src-tauri/src/tray_bridge.rs:98`, `:120`).
- planner decision: remembered tabs are per kind (one for Proxies, one for Tunnels), kept for the window session only, recorded only when the user picks a tab; a new unsaved item opens on the default tab.
- user approved the goal (Gate A), the isolated branch (Gate B), and execution (Gate C) on 2026-12-01; user chose that the tray follows the saved sidebar order
- Gate B: branch goal/20261201-sidebar-ux created from main at baseline ad25580006fc223efb9457385846f36fab14a862; previous completed ledger (20261127-airswitch-routing-ux) replaced, recoverable from Git history
- delegated phase-0001 to opencode (default model) via herdr-subagent
- phase-0001 done: sidebar renders Linked/Manual/Auto pill; editor header reads "Auto"; svelte-check 0/0, test 104 pass, build succeeds; Verify block passed
- planner reviewed phase-0001: diff bb124aa..cdb7a97 matches the plan; re-ran npm run check (0/0), npm test (104 pass), npm run build with dist unchanged; accepted
- delegated phase-0002 to opencode (default model) via herdr-subagent
- phase-0002 done: remembered editor tab per kind added to store (`lastProxyTab`, `lastTunnelTab`), ProxyEditor/TunnelEditor seed `activeTab` from it and record on user pick via `pickTab`; Verify block passed (grep counts 1/1/2/3, svelte-check 0/0, npm test 104 pass, vite build succeeded); committed source + regenerated dist on branch goal/20261201-sidebar-ux
- planner reviewed phase-0002: diff e982ea4..5ba0ca2 matches snippets A-C; re-ran npm run check (0/0), npm test (104 pass), npm run build with dist unchanged; accepted
- delegated phase-0003 to agy --model gemini-4-neon-medium via herdr-subagent
- phase-0003 done: added `reorder_by_id`, `reorder_proxies`/`reorder_tunnels` controller methods + tests + IPC commands + UI client/mock support, removed name sorting in `tray_bridge.rs`, updated DOX.md/src-tauri/DOX.md; Verify block passed (clippy clean, cargo test 173+6 pass, svelte-check 0/0, npm test 104 pass, tray_bridge sort_by = 0)
- planner reviewed phase-0003: diff a8dfecb..2b75fb5 read in full, matches plan; re-ran clippy -D warnings (clean), cargo test -p rusty-conduit-gui (173+6 pass, both reorder tests and tray test ran), npm run check (0/0), npm test (104 pass); confirmed reorder bumps the config revision the tray loop watches; accepted
- delegated phase-0004 to agy --model gemini-4-neon-medium via herdr-subagent
- phase-0004 done: added optimistic `reorderProxies`/`reorderTunnels` to `stores.svelte.ts`, sidebar Move up/Move down menu items, Alt+↑/↓ keyboard reordering with focus restore, pointer drag reordering with drop indicator and post-drag click swallow, `role="status"` announcements, updated `src-tauri/ui/DOX.md`, rebuilt `src-tauri/ui/dist/`; Verify block passed (svelte-check 0/0, npm test 104 pass, vite build succeeded, grep checks pass)
- planner reviewed phase-0004: diff b8267d6..b827dfa read in full; checks re-run; accepted
- Gate D passed (automated); Goal status awaiting-acceptance
- user ran the manual checks in the app (including order persistence across restart) and accepted the result on 2026-12-01; squash checks passed; squashed 15 goal commits into one commit on top of the baseline
