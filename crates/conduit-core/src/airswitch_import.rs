//! `conduit-core` — AirSwitch / ZeroOmega / SwitchyOmega `.bak` import into a v2 [`Proxy`].
//!
//! A thin adapter over the engine's importer ([`rusty_conduit_engine::import::convert`]), which
//! parses the backup (plain or base64 JSON), maps `FixedProfile`s onto upstream profiles
//! (per-scheme servers become a `composite`), flattens the selected `SwitchProfile` (nested
//! SwitchProfiles, VirtualProfiles, and inline rule lists included) into one routing table, and
//! reports everything it skips or changes as a warning. This module turns that result into a
//! [`Proxy`]: profiles keep their slug names and AirSwitch color, rules the engine could not
//! represent are dropped (the engine's warnings name them), and the Proxy is named after the
//! imported SwitchProfile (or the startup profile when there is none).
//!
//! Passwords are never stored in the [`Proxy`]: each non-empty password is moved into an
//! [`ExtractedSecret`] (zeroized on drop) and the profile's `password` is left `None`. The caller
//! stores the secret in the Vault and attaches an `UpstreamPasswordSource::Vault` reference.

use std::fmt;

use rusty_conduit_engine::import::{self as engine, ImportOptions, ImportedProfile};
use rusty_conduit_engine::routing::ProfileType;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::v2_model::{Proxy, RouteOneOrMany, RoutingTablesConfig, UpstreamKind, UpstreamProfile};

/// The built-in `direct` profile name.
const DIRECT: &str = "direct";
/// Proxy name used when the backup gives none.
const DEFAULT_PROXY_NAME: &str = "AirSwitch import";
/// The engine's advice for a plaintext password, written for its TOML output.
const ENGINE_PLAINTEXT_NOTE: &str =
    "password imported in plaintext from the backup; consider password_env or password_file";

/// A password taken out of an imported file. It is never written into the [`Proxy`]; the caller
/// stores it in the Vault for the named profile. The value is zeroized on drop and redacted in
/// `Debug` output.
#[derive(Clone)]
pub struct ExtractedSecret {
    /// The [`UpstreamProfile::name`] the password belongs to.
    pub profile_name: String,
    pub password: Zeroizing<String>,
}

impl fmt::Debug for ExtractedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtractedSecret")
            .field("profile_name", &self.profile_name)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Why an import failed (everything else is a warning).
#[derive(Debug, Error)]
pub enum ImportError {
    #[error("not an AirSwitch backup: {0}")]
    Parse(String),
    #[error("not an AirSwitch backup: the top-level JSON value must be an object")]
    NotObject,
    #[error("not an AirSwitch backup: it contains no profiles (keys starting with `+`)")]
    NoProfiles,
    #[error("SwitchProfile {name:?} not found; available SwitchProfiles: {}", list(.available))]
    ProfileNotFound { name: String, available: Vec<String> },
    #[error(
        "profile {name:?} is a {kind}, not a SwitchProfile; available SwitchProfiles: {}",
        list(.available)
    )]
    NotSwitchProfile { name: String, kind: String, available: Vec<String> },
    #[error(
        "the backup has several SwitchProfiles and none is the startup profile; choose one: {}",
        list(.available)
    )]
    AmbiguousSwitch { available: Vec<String> },
    #[error("SwitchProfile cycle detected: {}", .cycle.join(" -> "))]
    Cycle { cycle: Vec<String> },
}

impl From<engine::ImportError> for ImportError {
    fn from(e: engine::ImportError) -> Self {
        use engine::ImportError as E;
        match e {
            E::Parse(m) => Self::Parse(m),
            E::NotObject => Self::NotObject,
            E::ProfileNotFound { name, available } => Self::ProfileNotFound { name, available },
            E::NotSwitchProfile { name, kind, available } => Self::NotSwitchProfile { name, kind, available },
            E::AmbiguousSwitch { available } => Self::AmbiguousSwitch { available },
            E::Cycle { cycle } => Self::Cycle { cycle },
        }
    }
}

fn list(names: &[String]) -> String {
    if names.is_empty() {
        "(none)".to_string()
    } else {
        names.iter().map(|n| format!("{n:?}")).collect::<Vec<_>>().join(", ")
    }
}

/// The result of [`import_airswitch_bak`].
#[derive(Debug, Clone)]
pub struct AirSwitchImport {
    /// The imported Proxy. Its profiles carry no passwords; see `extracted_secrets`.
    pub proxy: Proxy,
    /// Passwords found in the backup, one per profile, for the Vault.
    pub extracted_secrets: Vec<ExtractedSecret>,
    /// Everything that was skipped or changed, in plain words.
    pub warnings: Vec<String>,
    /// Number of upstream profiles in `proxy`.
    pub profile_count: usize,
    /// Number of routing rules in `proxy`.
    pub rule_count: usize,
}

/// Import an AirSwitch / ZeroOmega / SwitchyOmega `.bak` backup (JSON or base64 JSON).
///
/// `name` selects the `SwitchProfile` to import as the routing table. Without it, the startup
/// profile is used when it is a SwitchProfile, or the only SwitchProfile when there is exactly
/// one. The Proxy is named after the imported SwitchProfile.
pub fn import_airswitch_bak(json: &str, name: Option<&str>) -> Result<AirSwitchImport, ImportError> {
    let options = engine::airswitch::parse_options(json)?;
    if !options.keys().any(|k| k.starts_with('+')) {
        return Err(ImportError::NoProfiles);
    }
    let imported = engine::convert(json, &{
        let mut import_options = ImportOptions::default();
        import_options.profile = name.map(str::to_string);
        import_options
    })?;

    let mut secrets = Vec::new();
    let mut warnings: Vec<String> = imported
        .warnings
        .iter()
        .map(|w| w.replace(ENGINE_PLAINTEXT_NOTE, "password moved to the Vault").replace("; written commented out", "; skipped"))
        .collect();
    // Nothing is dropped silently: name every other non-FixedProfile. The engine follows only
    // the profiles the selected SwitchProfile references, and folds those into its rules.
    for (key, value) in &options {
        let Some(profile) = key.strip_prefix('+') else { continue };
        let kind = value.get("profileType").and_then(|v| v.as_str()).unwrap_or("");
        let mentioned = format!("profile {profile:?}");
        if kind == "FixedProfile"
            || imported.switch_profile.as_deref() == Some(profile)
            || warnings.iter().any(|w| w.contains(&mentioned))
        {
            continue;
        }
        let kind = if kind.is_empty() { "no profileType" } else { kind };
        warnings.push(format!(
            "profile {profile:?} ({kind}) is not imported on its own; only rules the selected SwitchProfile reaches through it are kept"
        ));
    }
    let mut profiles = Vec::new();
    for p in imported.profiles {
        match upstream_of(p, &mut secrets) {
            Ok(profile) => profiles.push(profile),
            Err(warning) => warnings.push(warning),
        }
    }

    let name = match &imported.switch_profile {
        Some(switch) => switch.clone(),
        None => options
            .get("-startupProfileName")
            .and_then(|v| v.as_str())
            .filter(|s| options.contains_key(&format!("+{s}")))
            .unwrap_or(DEFAULT_PROXY_NAME)
            .to_string(),
    };
    let routing = RoutingTablesConfig {
        default: match imported.default.as_slice() {
            [] => RouteOneOrMany::One(DIRECT.to_string()),
            [one] => RouteOneOrMany::One(one.clone()),
            many => RouteOneOrMany::Many(many.to_vec()),
        },
        rules: imported.rules.into_iter().filter(|r| r.skipped.is_none()).map(|r| r.rule).collect(),
        ..RoutingTablesConfig::default()
    };
    let proxy = Proxy { name, profiles, routing, ..Proxy::default() };
    Ok(AirSwitchImport {
        profile_count: proxy.profiles.len(),
        rule_count: proxy.routing.rules.len(),
        proxy,
        extracted_secrets: secrets,
        warnings,
    })
}

/// Map one engine profile onto an [`UpstreamProfile`], moving its password into `secrets`.
/// A composite's unset per-scheme part uses the fallback, and an unset fallback goes `direct`
/// (the engine router's semantics).
fn upstream_of(p: ImportedProfile, secrets: &mut Vec<ExtractedSecret>) -> Result<UpstreamProfile, String> {
    let c = p.config;
    let kind = match c.kind {
        ProfileType::Http => UpstreamKind::Http,
        ProfileType::Https => UpstreamKind::Https { tls_insecure_skip_verify: c.tls_insecure_skip_verify },
        ProfileType::Socks5 => UpstreamKind::Socks5,
        ProfileType::Socks4a => UpstreamKind::Socks4a,
        ProfileType::Composite => {
            let fallback = c.fallback_proxy.clone().unwrap_or_else(|| DIRECT.to_string());
            UpstreamKind::Composite {
                http: c.http_proxy.clone().unwrap_or_else(|| fallback.clone()),
                https: c.https_proxy.clone().unwrap_or_else(|| fallback.clone()),
                fallback,
            }
        }
        other => return Err(format!("profile `{}` ({other:?}) skipped: not an upstream proxy", p.key)),
    };
    if let Some(password) = c.password.filter(|pw| !pw.is_empty()) {
        secrets.push(ExtractedSecret { profile_name: p.key.clone(), password: Zeroizing::new(password) });
    }
    Ok(UpstreamProfile {
        name: p.key,
        kind,
        host: c.host,
        port: c.port,
        username: c.username,
        password: None,
        bypass: c.bypass,
        color: p.color,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2_validate::validate_proxy;
    use crate::v2_model::RouteHostLevels;
    use base64::Engine as _;
    use rusty_conduit_engine::import::slugify;
    use serde_json::json;

    fn backup() -> String {
        json!({
            "-startupProfileName": "auto switch",
            "+Work Proxy": {
                "profileType": "FixedProfile",
                "name": "Work Proxy",
                "color": "#99ccee",
                "fallbackProxy": { "scheme": "http", "host": "proxy.corp.example", "port": 3128 },
                "auth": { "fallbackProxy": { "username": "alice", "password": "hunter2-secret" } },
                "bypassList": [
                    { "conditionType": "BypassCondition", "pattern": "<local>" },
                    { "conditionType": "BypassCondition", "pattern": "10.0.0.0/8" },
                    { "conditionType": "HostWildcardCondition", "pattern": "*.x" }
                ]
            },
            "+socks": {
                "profileType": "FixedProfile",
                "fallbackProxy": { "scheme": "socks4", "host": "127.0.0.1", "port": 1081 }
            },
            "+auto switch": {
                "profileType": "SwitchProfile",
                "defaultProfileName": "direct",
                "rules": [
                    { "condition": { "conditionType": "HostWildcardCondition", "pattern": "*.corp.example|intranet" }, "profileName": "Work Proxy" },
                    { "condition": { "conditionType": "HostRegexCondition", "pattern": "^db\\d+\\.corp$" }, "profileName": "Work Proxy" },
                    { "condition": { "conditionType": "UrlWildcardCondition", "pattern": "http://*/api/*" }, "profileName": "socks" },
                    { "condition": { "conditionType": "UrlRegexCondition", "pattern": "^https?://ads\\." }, "profileName": "direct" },
                    { "condition": { "conditionType": "KeywordCondition", "pattern": "tracker" }, "profileName": "direct" },
                    { "condition": { "conditionType": "IpCondition", "ip": "192.168.0.0", "prefixLength": 16 }, "profileName": "direct" },
                    { "condition": { "conditionType": "HostLevelsCondition", "minValue": 0, "maxValue": 0 }, "profileName": "direct" },
                    { "condition": { "conditionType": "BypassCondition", "pattern": "<local>" }, "profileName": "direct" },
                    { "condition": { "conditionType": "TimeCondition", "startHour": 9, "endHour": 17 }, "profileName": "Work Proxy" },
                    { "condition": { "conditionType": "WeekdayCondition", "startDay": 1, "endDay": 5 }, "profileName": "Work Proxy" },
                    { "condition": { "conditionType": "HostWildcardCondition", "pattern": "*.sys" }, "profileName": "system" },
                    { "condition": { "conditionType": "FancyCondition", "pattern": "x" }, "profileName": "direct" },
                    { "condition": { "conditionType": "HostWildcardCondition", "pattern": "*.pac" }, "profileName": "my pac" }
                ]
            },
            "+my pac": { "profileType": "PacProfile", "pacUrl": "http://wpad/wpad.dat" },
            "+lists": { "profileType": "RuleListProfile" },
            "+virt": { "profileType": "VirtualProfile", "defaultProfileName": "socks" },
            "schemaVersion": 2
        })
        .to_string()
    }

    #[test]
    fn airswitch_imports_profiles_rules_and_extracts_passwords() {
        let out = import_airswitch_bak(&backup(), None).unwrap();
        let p = &out.proxy;
        assert_eq!(p.name, "auto switch");
        assert_eq!(out.profile_count, 2);
        let work = p.profiles.iter().find(|x| x.name == "work_proxy").unwrap();
        assert_eq!(work.kind, UpstreamKind::Http);
        assert_eq!(work.host.as_deref(), Some("proxy.corp.example"));
        assert_eq!(work.port, Some(3128));
        assert_eq!(work.username.as_deref(), Some("alice"));
        assert_eq!(work.password, None);
        assert_eq!(work.color.as_deref(), Some("#99ccee"));
        assert_eq!(work.bypass, vec!["<local>".to_string(), "10.0.0.0/8".to_string()]);
        let socks = p.profiles.iter().find(|x| x.name == "socks").unwrap();
        assert_eq!(socks.kind, UpstreamKind::Socks4a);

        assert_eq!(out.extracted_secrets.len(), 1);
        assert_eq!(out.extracted_secrets[0].profile_name, "work_proxy");
        assert_eq!(out.extracted_secrets[0].password.as_str(), "hunter2-secret");

        // 13 rules: system → direct (kept), Fancy and PAC target skipped.
        assert_eq!(out.rule_count, 11);
        let rules = &p.routing.rules;
        assert_eq!(
            rules[0].host_wildcard.as_ref().unwrap().as_slice(),
            ["*.corp.example".to_string(), "intranet".to_string()]
        );
        assert_eq!(rules[0].target.as_slice(), ["work_proxy".to_string()]);
        assert!(rules[1].host_regex.is_some());
        assert!(rules[2].url_wildcard.is_some());
        assert_eq!(rules[2].target.as_slice(), ["socks".to_string()]);
        assert!(rules[3].url_regex.is_some());
        assert!(rules[4].keyword.is_some());
        assert_eq!(rules[5].cidr.as_ref().unwrap().as_slice(), ["192.168.0.0/16".to_string()]);
        assert_eq!(rules[6].host_levels, Some(RouteHostLevels { min: Some(0), max: Some(0) }));
        assert!(rules[7].bypass.is_some());
        assert_eq!(rules[8].time.as_ref().unwrap().as_slice(), ["09:00-17:59".to_string()]);
        assert_eq!(rules[9].weekday.as_ref().unwrap().as_slice().len(), 5);
        assert_eq!(rules[10].target.as_slice(), ["direct".to_string()]);
        assert_eq!(p.routing.default.as_slice(), ["direct".to_string()]);

        validate_proxy(p, &[], &[]).unwrap();
    }

    #[test]
    fn airswitch_warns_about_everything_skipped() {
        let out = import_airswitch_bak(&backup(), None).unwrap();
        let all = out.warnings.join("\n");
        for needle in [
            "\"my pac\" (PacProfile): JavaScript PAC scripts are not executed",
            "\"lists\" (RuleListProfile) is not imported on its own",
            "\"virt\" (VirtualProfile) is not imported on its own",
            "SystemProfile has no server-side equivalent",
            "unsupported conditionType \"FancyCondition\"); skipped",
            "profile \"my pac\" is a PacProfile",
            "SOCKS4 proxy imported as socks4a",
            "bypassList entry \"HostWildcardCondition\"",
            "password moved to the Vault",
        ] {
            assert!(all.contains(needle), "missing warning {needle:?} in:\n{all}");
        }
    }

    #[test]
    fn airswitch_never_keeps_plaintext_passwords() {
        let out = import_airswitch_bak(&backup(), None).unwrap();
        let json = serde_json::to_string(&out.proxy).unwrap();
        assert!(!json.contains("hunter2-secret"));
        let debug = format!("{out:?}");
        assert!(!debug.contains("hunter2-secret"));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn airswitch_per_scheme_servers_become_a_composite() {
        let bak = json!({
            "+split": {
                "profileType": "FixedProfile",
                "fallbackProxy": { "scheme": "socks5", "host": "s.example", "port": 1080 },
                "proxyForHttp": { "scheme": "http", "host": "h.example", "port": 8080 },
                "auth": { "proxyForHttp": { "username": "u", "password": "pw-http" } }
            },
            "-startupProfileName": "split"
        })
        .to_string();
        let out = import_airswitch_bak(&bak, None).unwrap();
        let p = &out.proxy;
        assert_eq!(p.name, "split");
        assert_eq!(p.routing.default.as_slice(), ["split".to_string()]);
        let composite = p.profiles.iter().find(|x| x.name == "split").unwrap();
        assert_eq!(
            composite.kind,
            UpstreamKind::Composite {
                http: "split_http".into(),
                https: "split_fallback".into(),
                fallback: "split_fallback".into()
            }
        );
        assert_eq!(out.extracted_secrets[0].profile_name, "split_http");
        assert!(out.warnings.iter().any(|w| w.contains("no SwitchProfile")));
        validate_proxy(p, &[], &[]).unwrap();
    }

    #[test]
    fn airswitch_accepts_base64_and_selects_switch_by_name() {
        let bak = json!({
            "+a": { "profileType": "SwitchProfile", "defaultProfileName": "direct", "rules": [] },
            "+b": { "profileType": "SwitchProfile", "defaultProfileName": "system", "rules": [] }
        })
        .to_string();
        assert!(matches!(
            import_airswitch_bak(&bak, None),
            Err(ImportError::AmbiguousSwitch { .. })
        ));
        let encoded = base64::engine::general_purpose::STANDARD.encode(&bak);
        let out = import_airswitch_bak(&encoded, Some("b")).unwrap();
        assert_eq!(out.proxy.name, "b");
        assert!(out.warnings.iter().any(|w| w.contains("\"a\" (SwitchProfile) is not imported on its own")));
        assert!(matches!(
            import_airswitch_bak(&bak, Some("zzz")),
            Err(ImportError::ProfileNotFound { .. })
        ));
    }

    #[test]
    fn airswitch_rejects_non_backups() {
        assert!(matches!(import_airswitch_bak("{ nope", None), Err(ImportError::Parse(_))));
        assert!(matches!(import_airswitch_bak("[1]", None), Err(ImportError::Parse(_))));
        assert!(matches!(import_airswitch_bak("{\"x\":1}", None), Err(ImportError::NoProfiles)));
        let bak = json!({ "+f": { "profileType": "FixedProfile",
            "fallbackProxy": { "scheme": "http", "host": "h", "port": 1 } } })
        .to_string();
        assert!(matches!(
            import_airswitch_bak(&bak, Some("f")),
            Err(ImportError::NotSwitchProfile { .. })
        ));
    }

    #[test]
    fn airswitch_slug_names_avoid_builtins_and_collisions() {
        let bak = json!({
            "+Direct": { "profileType": "FixedProfile",
                "fallbackProxy": { "scheme": "http", "host": "a", "port": 1 } },
            "+direct!": { "profileType": "FixedProfile",
                "fallbackProxy": { "scheme": "https", "host": "b", "port": 2 } }
        })
        .to_string();
        let out = import_airswitch_bak(&bak, None).unwrap();
        let names: Vec<_> = out.proxy.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["direct_2", "direct_3"]);
        assert_eq!(slugify("Work Proxy"), "work_proxy");
        assert_eq!(slugify("!!"), "profile");
    }

    #[test]
    fn airswitch_flattens_nested_switch_profiles_and_rejects_cycles() {
        let bak = json!({
            "-startupProfileName": "outer",
            "+P": { "profileType": "FixedProfile", "color": "#123456",
                "fallbackProxy": { "scheme": "http", "host": "h", "port": 1 } },
            "+outer": { "profileType": "SwitchProfile", "defaultProfileName": "inner",
                "rules": [{ "condition": { "conditionType": "HostWildcardCondition", "pattern": "*.corp" },
                    "profileName": "inner" }] },
            "+inner": { "profileType": "SwitchProfile", "defaultProfileName": "virt",
                "rules": [{ "condition": { "conditionType": "IpCondition", "ip": "10.0.0.0", "prefixLength": 8 },
                    "profileName": "P" }] },
            "+virt": { "profileType": "VirtualProfile", "defaultProfileName": "P" }
        })
        .to_string();
        let out = import_airswitch_bak(&bak, None).unwrap();
        let p = &out.proxy;
        assert_eq!(p.name, "outer");
        let first = &p.routing.rules[0];
        assert!(first.host_wildcard.is_some() && first.cidr.is_some(), "outer AND inner condition");
        assert_eq!(first.target.as_slice(), ["p".to_string()]);
        assert_eq!(p.routing.default.as_slice(), ["p".to_string()]);
        assert_eq!(p.profiles[0].color.as_deref(), Some("#123456"));
        validate_proxy(p, &[], &[]).unwrap();

        let cyclic = json!({
            "+a": { "profileType": "SwitchProfile", "defaultProfileName": "b", "rules": [] },
            "+b": { "profileType": "SwitchProfile", "defaultProfileName": "a", "rules": [] }
        })
        .to_string();
        let err = import_airswitch_bak(&cyclic, Some("a")).unwrap_err();
        assert!(matches!(err, ImportError::Cycle { .. }), "{err}");
        assert!(err.to_string().contains("a -> b -> a"), "{err}");
    }
}
