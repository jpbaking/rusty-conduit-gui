# phase-0002 — Engine routing types under the GUI's names

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: Replace conduit-core's copy of the routing types with the engine's `Serialize` routing types (kept under the GUI's names as aliases), delete the field-by-field conversion, and keep the JSON that the frontend and saved files see unchanged.
- Done when: every command in `## Verify` exits 0, including the new test `proxy_routing_serializes_default_fields_in_full`.
- Pattern to follow: the planner's scratch trial of exactly these edits (clippy clean, 680 tests passed)

## Context
`crates/conduit-core/src/v2_model.rs` defines `RouteInbound`, `RouteOneOrMany`, `RouteTarget`, `RoutePortSpec`, `RouteHostLevels`, `RoutingRule`, `RoutingTable`, `RoutingTablesConfig` as copies of the engine's `Inbound`, `OneOrMany`, `Target`, `PortSpec`, `HostLevels`, `RuleConfig`, `RoutingTableConfig`, `RoutingConfig`, and `v2_mapping.rs` converts one into the other field by field. The engine types now derive `Serialize` but omit default-valued fields, while the frontend's TypeScript types (`match_all`, `disabled`, `inherit`, `rules`, `resolve_dns` required) and saved `config.json` files expect them; so `Proxy.routing` gets a `serialize_with` that writes them back. The planner checked that every routing field the GUI ever saved exists in the engine types (which reject unknown fields) and that the frontend sends only typed rule fields. Never run `cargo fmt` in this repo.

## Scope
- In: `crates/conduit-core/src/{v2_model,v2_mapping,lib,airswitch_import,toml_io,v2_validate}.rs`, `crates/conduit-runtime/src/proxy_manager.rs`, `crates/conduit-runtime/tests/u2_tunnels_proxies.rs`, `src-tauri/src/controller/proxies.rs`, `src-tauri/tests/secret_leak_scan.rs`, `crates/conduit-core/DOX.md` (one line)
- Out: `src-tauri/ui/` (no frontend change), `Cargo.toml`, `Cargo.lock`, every other file

## Sub-tasks
1. [done] `crates/conduit-core/src/v2_model.rs`: replace everything from the line `// Routing — mirrors \`rusty_conduit_engine::routing\`, with \`Serialize\`.` down to, but not including, the line `/// A saved proxy: listeners, upstream profiles, routing, filter, and MITM.` with Block 1 followed by one blank line. Then (a) insert the line `    #[serde(serialize_with = "serialize_routing_full")]` directly above the line `    pub routing: RoutingTablesConfig,` in `pub struct Proxy`; (b) delete the now-unused function `fn is_false(v: &bool) -> bool { !*v }` (three lines, about line 47) — done when: `grep -c '^pub struct RoutingRule\|^pub enum RouteOneOrMany\|^pub struct RoutingTablesConfig' crates/conduit-core/src/v2_model.rs` prints `0` and `grep -c 'serialize_with = "serialize_routing_full"' crates/conduit-core/src/v2_model.rs` prints `1`.
   Block 1:
   ```rust
   // Routing — the engine's routing config types under the GUI's historical names.
   // ---------------------------------------------------------------------------
   
   pub use rusty_conduit_engine::routing::{
       HostLevels, Inbound, OneOrMany, PortSpec, RoutingConfig, RoutingTableConfig, RuleConfig, Target,
   };
   
   /// Inbound protocol family a rule can match (engine [`Inbound`]).
   pub type RouteInbound = Inbound;
   /// A value written as one item or a list (engine [`OneOrMany`]).
   pub type RouteOneOrMany<T> = OneOrMany<T>;
   /// A routing target: one profile name or an ordered failover chain (engine [`Target`]).
   pub type RouteTarget = Target;
   /// One `port` matcher entry: a number or an inclusive range string (engine [`PortSpec`]).
   pub type RoutePortSpec = PortSpec;
   /// `host_levels` matcher (engine [`HostLevels`]).
   pub type RouteHostLevels = HostLevels;
   /// One routing rule (engine [`RuleConfig`]).
   pub type RoutingRule = RuleConfig;
   /// A split `http` / `socks` override table (engine [`RoutingTableConfig`]).
   pub type RoutingTable = RoutingTableConfig;
   /// The unified routing table plus optional split overrides (engine [`RoutingConfig`]).
   pub type RoutingTablesConfig = RoutingConfig;
   
   /// The built-in `direct` profile name.
   const ROUTE_DIRECT: &str = "direct";
   
   /// A rule with no matchers set, sending traffic to `target`.
   pub fn rule_to_target(target: RouteTarget) -> RoutingRule {
       RuleConfig {
           name: None,
           inbound: None,
           host: None,
           host_wildcard: None,
           host_regex: None,
           cidr: None,
           ip: None,
           port: None,
           host_levels: None,
           bypass: None,
           weekday: None,
           time: None,
           url_wildcard: None,
           url_regex: None,
           keyword: None,
           match_all: false,
           disabled: false,
           resolve_dns: None,
           bypass_mitm: false,
           target,
       }
   }
   
   /// Serialize [`Proxy::routing`] with every table's `rules` and `resolve_dns` / `inherit`, and every
   /// rule's `match_all` / `disabled`, written out even at their defaults: the engine omits
   /// default-valued fields, but the frontend and saved `config.json` files expect them present.
   fn serialize_routing_full<S: serde::Serializer>(routing: &RoutingConfig, serializer: S) -> Result<S::Ok, S::Error> {
       use serde::ser::Error as _;
       use serde_json::Value;
   
       fn fill_rules(table: &mut serde_json::Map<String, Value>) {
           if let Value::Array(rules) = table.entry("rules").or_insert_with(|| Value::Array(Vec::new())) {
               for rule in rules.iter_mut().filter_map(Value::as_object_mut) {
                   rule.entry("match_all").or_insert(Value::Bool(false));
                   rule.entry("disabled").or_insert(Value::Bool(false));
               }
           }
       }
   
       let mut value = serde_json::to_value(routing).map_err(S::Error::custom)?;
       if let Some(top) = value.as_object_mut() {
           top.entry("resolve_dns").or_insert(Value::Bool(false));
           fill_rules(top);
           for key in ["http", "socks"] {
               if let Some(table) = top.get_mut(key).and_then(Value::as_object_mut) {
                   table.entry("inherit").or_insert(Value::Bool(false));
                   fill_rules(table);
               }
           }
       }
       value.serialize(serializer)
   }
   ```
2. [done] Every call `RoutingRule::to_target(` in the workspace becomes `rule_to_target(` (find them with `grep -rn 'RoutingRule::to_target(' crates src-tauri --include=*.rs`); in `src-tauri/tests/secret_leak_scan.rs` use the full path `conduit_core::rule_to_target(` instead — done when: `grep -rn 'RoutingRule::to_target(' crates src-tauri --include=*.rs` prints nothing.
3. [done] `crates/conduit-core/src/v2_mapping.rs`: (a) delete everything from the line `fn one_or_many<T: Clone>(v: &RouteOneOrMany<T>) -> OneOrMany<T> {` down to, but not including, the line `/// Convert a Proxy's [\`GlobalFilterConfig\`] into an engine [\`HostFilter\`].` (the functions `one_or_many`, `port_spec`, `inbound`, `host_levels`, `rule_config`, `table_config`, `routing_config`); (b) replace `        routing: routing_config(&proxy.routing),` with `        routing: proxy.routing.clone(),`; (c) in its `mod tests`, delete the whole test `fn routing_tables_convert_field_for_field()` (from its `#[test]` line to its closing `}`; it only tested the deleted conversion); (d) replace the import `use rusty_conduit_engine::routing::{ HostLevels, Inbound, OneOrMany, PortSpec, ProfileConfig, ProfileType, RoutingConfig, RoutingInput, RoutingTableConfig, RuleConfig, };` (three lines) with `use rusty_conduit_engine::routing::{ProfileConfig, ProfileType, RoutingInput};`; (e) in `crates/conduit-core/src/lib.rs` remove `routing_config, ` from the `pub use v2_mapping::{...}` list — done when: `grep -c 'fn routing_config\|fn rule_config\|fn table_config' crates/conduit-core/src/v2_mapping.rs` prints `0`. `fn one_or_many<T: Clone>(v: &RouteOneOrMany<T>) -> OneOrMany<T> {` down to, but not including, the line `/// Convert a Proxy's [\`GlobalFilterConfig\`] into an engine [\`HostFilter\`].` (the functions `one_or_many`, `port_spec`, `inbound`, `host_levels`, `rule_config`, `table_config`, `routing_config`); (b) replace `        routing: routing_config(&proxy.routing),` with `        routing: proxy.routing.clone(),`; (c) in its `mod tests`, delete the whole test `fn routing_tables_convert_field_for_field()` (from its `#[test]` line to its closing `}`; it only tested the deleted conversion); (d) replace the import `use rusty_conduit_engine::routing::{ HostLevels, Inbound, OneOrMany, PortSpec, ProfileConfig, ProfileType, RoutingConfig, RoutingInput, RoutingTableConfig, RuleConfig, };` (three lines) with `use rusty_conduit_engine::routing::{ProfileConfig, ProfileType, RoutingInput};`; (e) in `crates/conduit-core/src/lib.rs` remove `routing_config, ` from the `pub use v2_mapping::{...}` list — done when: `grep -c 'fn routing_config\|fn rule_config\|fn table_config' crates/conduit-core/src/v2_mapping.rs` prints `0`.
4. [done] `crates/conduit-runtime/src/proxy_manager.rs`: delete the function `fn engine_inbound(inbound: RouteInbound) -> Inbound { match ... }` (six lines plus the blank line after it) and replace its one call `inbound: engine_inbound(inbound),` with `inbound,` — done when: `grep -c 'engine_inbound' crates/conduit-runtime/src/proxy_manager.rs` prints `0`.
5. [done] Build and fix only these two kinds of compiler/clippy errors, one at a time, until `cargo clippy --workspace --all-targets --locked -- -D warnings` passes: (1) `cannot find function rule_to_target` → add `rule_to_target` to that module's existing `use conduit_core::{...}` or `use crate::v2_model::{...}` list (in a `mod tests`, to the test module's own `use` list; if the module has none, add `use crate::v2_model::rule_to_target;` or `use conduit_core::rule_to_target;` below `use super::*;`); (2) `unused import: X` / `cannot find type X` where X is one of `Inbound`, `OneOrMany`, `RoutingRule`, `RoutingTablesConfig`, `RouteHostLevels`, `RouteInbound`, `RoutePortSpec` → remove X from the named `use` list, or add it to the test module's `use` list where a test still needs it (`use rusty_conduit_engine::routing::Inbound;` for `Inbound`). Any other error kind → escalate. The planner's trial needed these edits in `v2_mapping.rs` (module imports and its `mod tests`), `airswitch_import.rs`, `toml_io.rs` (test module), `v2_validate.rs` (test module), `proxy_manager.rs` (module import and `mod tests`), `u2_tunnels_proxies.rs`, and `src-tauri/src/controller/proxies.rs` (test module) — done when: clippy passes.
6. [done] In `crates/conduit-core/src/v2_model.rs` `mod tests`, insert Block 2 directly after the lines `    use super::*;` and `    use serde_json::json;` and the blank line after them; and in `crates/conduit-core/DOX.md`, on the **v2 Tunnel / Proxy model** line, replace `and routing; validation;` with `and routing (the engine's routing config types under the GUI's names, written in full by \`serialize_routing_full\`); validation;` — done when: `cargo test --locked -p conduit-core proxy_routing_serializes_default_fields_in_full` reports `1 passed`.
   Block 2:
   ```rust
       #[test]
       fn proxy_routing_serializes_default_fields_in_full() {
           let routing = RoutingTablesConfig {
               rules: vec![rule_to_target(RouteOneOrMany::One("block".into()))],
               http: Some(RoutingTable::default()),
               ..RoutingTablesConfig::default()
           };
           let proxy = Proxy { routing, ..Proxy::default() };
           let value = serde_json::to_value(&proxy).unwrap();
           assert_eq!(
               value["routing"],
               json!({
                   "default": "direct",
                   "resolve_dns": false,
                   "rules": [{ "match_all": false, "disabled": false, "target": "block" }],
                   "http": { "inherit": false, "rules": [] }
               })
           );
           let back: Proxy = serde_json::from_value(value).unwrap();
           assert_eq!(back.routing, proxy.routing);
       }

   ```
7. [done] Run every command in `## Verify` — done when: all exit 0.

## Verify
```sh
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 scripts/check-pure-rust-crypto.py
test "$(grep -c '^pub struct RoutingRule\|^pub enum RouteOneOrMany\|^pub struct RoutingTable {\|^pub struct RoutingTablesConfig' crates/conduit-core/src/v2_model.rs)" = 0
test "$(grep -c 'fn routing_config\|fn rule_config' crates/conduit-core/src/v2_mapping.rs)" = 0
git diff --exit-code HEAD -- src-tauri/ui Cargo.toml Cargo.lock
```

## Escalate when
- A compile or clippy error is not one of the two kinds in sub-task 5 → stop, set Status: needs-human — reason: paste the error.
- Any existing test fails (in particular anything that loads or saves `config.json`, imports or exports TOML, or the frontend IPC) → stop, set Status: needs-human — reason: name the test and paste the failure.
- The new JSON test fails → stop, set Status: needs-human — reason: paste the failure. Do not weaken it.

## Log
- (append-only, one line per event)
- sub-task 5 fix-up: `cargo test` failed `v2_model::tests::proxy_defaults` (missing field `routing`) — the `#[serde(default)]` was dropped when `serialize_with` was added; restored `#[serde(default, serialize_with = "serialize_routing_full")]` on `Proxy::routing`
- planner accepted phase-0002 (claude ornith): code equals the planner trial apart from `use`-list placement; Verify re-run (680 passed, clippy clean, PURE_RUST_CRYPTO_OK); nit left as is: `use crate::v2_model::{RoutingTable};` in toml_io's test module keeps single-item braces (the repo is not rustfmt-formatted)

## Evidence
- (append-only: command → observed result)
- sub-task 1: `grep -c '^pub struct RoutingRule\|^pub enum RouteOneOrMany\|^pub struct RoutingTablesConfig' crates/conduit-core/src/v2_model.rs` → 0; `grep -c 'serialize_with = "serialize_routing_full"' crates/conduit-core/src/v2_model.rs` → 1
- sub-task 2: `grep -rn 'RoutingRule::to_target(' crates src-tauri --include=*.rs` → (nothing, exit 1); `src-tauri/tests/secret_leak_scan.rs:658` now `conduit_core::rule_to_target(`
- sub-task 3: `grep -c 'fn routing_config\|fn rule_config\|fn table_config' crates/conduit-core/src/v2_mapping.rs` → 0
- sub-task 4: `grep -c 'engine_inbound' crates/conduit-runtime/src/proxy_manager.rs` → 0
- sub-task 5: `cargo clippy --workspace --all-targets --locked -- -D warnings` → clean (fixed: added `rule_to_target` to test-module `use` lists in v2_mapping.rs, v2_validate.rs, toml_io.rs, u2_tunnels_proxies.rs, proxy_manager.rs, proxies.rs; removed unused `RoutingRule`/`RoutingTablesConfig`/`Inbound` from module-level `use` lists where the type moved into test modules)
- sub-task 6: inserted Block 2 into `crates/conduit-core/src/v2_model.rs` `mod tests`; updated `crates/conduit-core/DOX.md` v2 Tunnel / Proxy model line; `cargo test --locked -p conduit-core proxy_routing_serializes_default_fields_in_full` → 1 passed
- sub-task 7: `cargo clippy --workspace --all-targets --locked -- -D warnings` → clean; `cargo test --workspace --locked` → 680 passed, 0 failed; `python3 scripts/check-pure-rust-crypto.py` → PURE_RUST_CRYPTO_OK; `uv run -q --no-project --with pyyaml python3 scripts/validate-release-config.py` → RELEASE_CONFIG_OK; `test "$(grep -c '^pub struct RoutingRule\|^pub enum RouteOneOrMany\|^pub struct RoutingTable {\|^pub struct RoutingTablesConfig' crates/conduit-core/src/v2_model.rs)" = 0` → ok; `test "$(grep -c 'fn routing_config\|fn rule_config' crates/conduit-core/src/v2_mapping.rs)" = 0` → ok; `git diff --exit-code HEAD -- src-tauri/ui Cargo.toml Cargo.lock` → ok
