# phase-0003 — The engine's .bak importer behind import_airswitch_bak

- Status: done
- Owner: planner
- Depends on: phase-0002
- Goal: Re-implement `import_airswitch_bak` as a thin adapter over `rusty_conduit_engine::import::convert`, keeping its signature, `AirSwitchImport`, `ExtractedSecret`, and the GUI's `ImportError` messages, and delete the GUI's own converter.
- Done when: every command in `## Verify` exits 0; `airswitch_import.rs` no longer parses conditions or profiles itself; tests cover colors, Vault secret extraction (no password left in the Proxy), composite per-scheme profiles, nested SwitchProfile flattening (new), skipped rules surfacing as warnings, and the selection errors.
- Pattern to follow: `../rusty-conduit-switch/src/import.rs` (`run_import`: the engine's `convert` with `ImportOptions { profile }`), and the CLI TOML import in `crates/conduit-core/src/toml_io.rs` (`import_rusty_conduit_switch_toml`) for mapping engine-shaped profiles onto `UpstreamProfile`

## Context
M-02 consumer side; user decision 2026-11-29 to keep colors via the engine's `ImportedProfile::color` (engine goal 20261129-engine-import-color). Profile names are slugs in both importers already. Mapping: each `ImportedProfile` → `UpstreamProfile` (`name` = `key`, kind from `config.kind` including `composite` with `http_proxy` / `https_proxy` / `fallback_proxy` filled per the GUI's composite rules, `color`), with any `config.password` moved into an `ExtractedSecret` and the profile's `password` left `None`; active `ImportedRule`s → `RoutingRule` (same type since phase-0002), skipped ones dropped (the engine already reports them in `warnings`); `default` → `RouteTarget` (one name or a chain); Proxy name = `switch_profile` or `AirSwitch import`. Engine `ImportError` maps onto the GUI enum with the GUI's wording (no CLI `--profile` hint); a `Cycle` variant is added because nested SwitchProfiles are now followed. The GUI's `NoProfiles` error stays (check for `+` keys with the engine's `parse_options` first). Behavior differences to record in the GUI docs: nested SwitchProfile / VirtualProfile / inline rule lists are flattened instead of skipped; B-08 fixes (engine M-17). Never run `cargo fmt` in this repo.

## Scope
- In: `crates/conduit-core/src/airswitch_import.rs`, `crates/conduit-core/src/lib.rs` (re-exports), `crates/conduit-core/Cargo.toml` (drop dependencies that become unused), `Cargo.lock`, `crates/conduit-core/DOX.md` (the importer line), `docs/` (the importer section, if any)
- Out: `src-tauri/ui/`, `crates/conduit-runtime/`, the import call sites in `src-tauri/src/controller/import_export.rs` (their signatures do not change)

## Sub-tasks
1. [done] Adapter over `convert` with the mapping above; delete the GUI converter — done when: `cargo build --workspace --locked` succeeds and `grep -c 'fn map_condition\|fn parse_options' crates/conduit-core/src/airswitch_import.rs` prints `0`.
2. [done] Tests: keep or adapt the existing adapter-level tests (colors, secrets, composite, warnings, selection errors) and add one for nested flattening — done when: `cargo test --locked -p conduit-core airswitch` passes.
3. [skipped — reason: no conduit-core dependency became unused (base64 is still used by known_hosts_import.rs, serde_json elsewhere); the DOX line was updated with sub-task 1] Drop dependencies that become unused in conduit-core, if any; DOX and docs lines — done when: `cargo clippy --workspace --all-targets --locked -- -D warnings` passes.

## Verify
```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 scripts/check-pure-rust-crypto.py
git diff --exit-code HEAD -- src-tauri/ui crates/conduit-runtime
```

## Escalate when
- The frontend import flow would need to change (for example a new error the UI must handle) → stop; ask the user.

## Log
- (append-only, one line per event)
- sub-task 1: `airswitch_import.rs` is a thin adapter over `rusty_conduit_engine::import::convert` (+162 / −617 lines): engine profiles → `UpstreamProfile` (slug names, color, composite parts default to the fallback, fallback to `direct`), passwords → `ExtractedSecret`, skipped rules dropped, Proxy named after the SwitchProfile (or the startup profile); `ImportError` keeps the GUI wording and gains `Cycle`; `NoProfiles` checked first with the engine's `parse_options`; engine warnings reworded where they were CLI-specific (`password moved to the Vault`, `; skipped` instead of `; written commented out`); the adapter warns about every non-FixedProfile it does not import on its own, so nothing is dropped silently
- sub-task 2: the 7 existing tests kept; 5 pass unchanged, 2 had their warning needles updated to the engine's wording; new test `airswitch_flattens_nested_switch_profiles_and_rejects_cycles`
- behavior differences (for the release notes): nested SwitchProfile / VirtualProfile / inline rule lists are now flattened instead of skipped; B-08 fixes (engine M-17); warning texts follow the engine's wording

## Evidence
- (append-only: command → observed result)
- `cargo test -p conduit-core --locked --lib airswitch` → 8 passed
- clippy exit 0; `cargo test --workspace --locked` → 681 passed; PURE_RUST_CRYPTO_OK; out-of-scope diff → exit 0
