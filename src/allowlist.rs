use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RuleAction {
    #[default]
    Allow,
    Deny,
}

impl RuleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleAction::Allow => "ALLOW",
            RuleAction::Deny => "DENY",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let t = raw.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("allow") {
            Ok(RuleAction::Allow)
        } else if t.eq_ignore_ascii_case("deny") || t.eq_ignore_ascii_case("block") {
            Ok(RuleAction::Deny)
        } else {
            Err(format!(
                "invalid rule action {raw:?}: expected ALLOW or DENY"
            ))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyOutcome {
    AllowRule,
    AllowDefault,
    DenyRule,
    DenyDefault,
}

impl PolicyOutcome {
    pub fn is_allowed(self) -> bool {
        matches!(self, PolicyOutcome::AllowRule | PolicyOutcome::AllowDefault)
    }

    pub fn reason(self) -> &'static str {
        match self {
            PolicyOutcome::AllowRule => "allowlist_match",
            PolicyOutcome::AllowDefault => "default_allow",
            PolicyOutcome::DenyRule => "blocked_by_rule",
            PolicyOutcome::DenyDefault => "not_in_allowlist",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowlistRule {
    pub id: i64,
    pub pattern: String,
    pub scope: String,
    #[serde(default)]
    pub action: RuleAction,
    pub note: String,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportEntry {
    pub pattern: String,
    pub scope: String,
    pub action: RuleAction,
    pub note: String,
}

#[derive(Debug, Clone)]
enum CompiledScope {
    Global,
    Cidr(IpNet),
    AppName(String),
}

#[derive(Debug, Clone)]
struct CompiledRule {
    pattern: String,
    scope: CompiledScope,
    action: RuleAction,
}

/// Hot-reloadable domain rule store supporting ALLOW and DENY rules.
/// Explicit DENY rules always take precedence over ALLOW rules and default-allow.
#[derive(Clone, Default)]
pub struct AllowlistStore {
    inner: Arc<RwLock<Vec<CompiledRule>>>,
}

impl AllowlistStore {
    pub fn new(rules: Vec<AllowlistRule>) -> Self {
        let store = Self::default();
        store.replace(rules);
        store
    }

    /// Atomically replaces the active rule snapshot.
    pub fn replace(&self, rules: Vec<AllowlistRule>) {
        let compiled = rules
            .into_iter()
            .filter(|r| r.enabled)
            .filter_map(|r| {
                let pattern = normalize_and_validate_pattern(&r.pattern).ok()?;
                let scope_str = normalize_scope(&r.scope).ok()?;
                let scope = compile_scope(&scope_str);
                Some(CompiledRule {
                    pattern,
                    scope,
                    action: r.action,
                })
            })
            .collect();

        if let Ok(mut guard) = self.inner.write() {
            *guard = compiled;
        }
    }

    /// Evaluates whether `host` from (`source_ip` / `source_name`) is permitted.
    /// Precedence: explicit `DENY` rule > explicit `ALLOW` rule > `default_allow`.
    pub fn evaluate(
        &self,
        host: &str,
        source_ip: IpAddr,
        source_name: &str,
        default_allow: bool,
    ) -> PolicyOutcome {
        let norm_host = normalize_host(host);
        if norm_host.is_empty() {
            return PolicyOutcome::DenyDefault;
        }
        let norm_source_name = source_name.trim().to_ascii_lowercase();

        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(_) => return PolicyOutcome::DenyDefault,
        };

        let mut matched_allow = false;
        for rule in guard.iter() {
            if !pattern_matches_host(&rule.pattern, &norm_host) {
                continue;
            }
            let scope_matches = match &rule.scope {
                CompiledScope::Global => true,
                CompiledScope::Cidr(net) => net.contains(&source_ip),
                CompiledScope::AppName(name) => {
                    !norm_source_name.is_empty() && norm_source_name == *name
                }
            };
            if !scope_matches {
                continue;
            }
            match rule.action {
                RuleAction::Deny => return PolicyOutcome::DenyRule,
                RuleAction::Allow => matched_allow = true,
            }
        }

        if matched_allow {
            PolicyOutcome::AllowRule
        } else if default_allow {
            PolicyOutcome::AllowDefault
        } else {
            PolicyOutcome::DenyDefault
        }
    }

    /// Strict deny-by-default check helper.
    pub fn is_allowed(&self, host: &str, source_ip: IpAddr, source_name: &str) -> bool {
        matches!(
            self.evaluate(host, source_ip, source_name, false),
            PolicyOutcome::AllowRule
        )
    }

    pub fn active_count(&self) -> usize {
        self.inner.read().map(|g| g.len()).unwrap_or(0)
    }
}

fn compile_scope(scope: &str) -> CompiledScope {
    if scope.eq_ignore_ascii_case("global") || scope.is_empty() {
        return CompiledScope::Global;
    }
    if let Ok(net) = scope.parse::<IpNet>() {
        return CompiledScope::Cidr(net);
    }
    if let Ok(ip) = scope.parse::<IpAddr>() {
        return CompiledScope::Cidr(IpNet::from(ip));
    }
    CompiledScope::AppName(scope.to_ascii_lowercase())
}

pub fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string()
}

pub fn normalize_and_validate_pattern(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let p = trimmed.trim_end_matches('.');

    if p.is_empty() {
        return Err("domain pattern cannot be empty".to_string());
    }
    if p == "." || p.starts_with("..") || p.contains("..") {
        return Err(format!("invalid domain pattern: {raw:?}"));
    }
    if p.contains('*') || p.contains('/') || p.contains(':') || p.contains(char::is_whitespace) {
        return Err(format!(
            "invalid domain pattern {raw:?}: use exact domain or leading-dot wildcard (e.g. .example.com)"
        ));
    }
    if !p
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(format!("invalid characters in domain pattern: {raw:?}"));
    }

    let check = p.strip_prefix('.').unwrap_or(p);
    if check.is_empty() {
        return Err(format!("invalid wildcard domain pattern: {raw:?}"));
    }
    for label in check.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return Err(format!("invalid domain label in pattern: {raw:?}"));
        }
    }

    Ok(p.to_string())
}

pub fn normalize_scope(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("global") {
        return Ok("global".to_string());
    }
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net.trunc().to_string());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.len() > 128
        || !lower
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(format!("invalid scope: {raw:?}"));
    }
    Ok(lower)
}

/// Exact pattern matches `host == pattern`.
/// Leading-dot wildcard (e.g. `.openai.com`) matches both `openai.com` and `*.openai.com`.
pub fn pattern_matches_host(pattern: &str, host: &str) -> bool {
    if let Some(base) = pattern.strip_prefix('.') {
        host == base || host.ends_with(pattern)
    } else {
        host == pattern
    }
}

/// Parses plain-text rule lines:
/// - Blank lines and `#` comment lines are ignored.
/// - Prefix a pattern with `!` to create a `DENY` rule (e.g. `!ads.example.com`).
/// - Supported forms:
///   - `api.telegram.org`
///   - `.openai.com # optional note`
///   - `.openai.com hermes # scoped to hermes`
///   - `!.tracker.net hermes # block for hermes`
pub fn parse_plaintext_allowlist(input: &str) -> (Vec<ImportEntry>, Vec<String>) {
    let mut entries = Vec::new();
    let mut errors = Vec::new();

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let (content, note) = match raw_line.split_once('#') {
            Some((c, n)) => (c.trim(), n.trim().to_string()),
            None => (raw_line.trim(), String::new()),
        };

        if content.is_empty() {
            continue;
        }

        let mut parts = content.split_whitespace();
        let raw_token = parts.next().unwrap_or("");
        let raw_scope = parts.next().unwrap_or("global");
        if parts.next().is_some() {
            errors.push(format!("line {line_no}: too many columns"));
            continue;
        }

        let (action, raw_pattern) = if let Some(rest) = raw_token.strip_prefix('!') {
            (RuleAction::Deny, rest)
        } else {
            (RuleAction::Allow, raw_token)
        };

        let pattern = match normalize_and_validate_pattern(raw_pattern) {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("line {line_no}: {e}"));
                continue;
            }
        };

        let scope = match normalize_scope(raw_scope) {
            Ok(s) => s,
            Err(e) => {
                errors.push(format!("line {line_no}: {e}"));
                continue;
            }
        };

        entries.push(ImportEntry {
            pattern,
            scope,
            action,
            note,
        });
    }

    (entries, errors)
}

pub fn format_plaintext_allowlist(rules: &[AllowlistRule]) -> String {
    let mut out = String::from("# egress-guard rules\n# format: [!]domain [scope] [# note]\n\n");
    for rule in rules {
        if !rule.enabled {
            out.push_str("# [disabled] ");
        }
        if rule.action == RuleAction::Deny {
            out.push('!');
        }
        out.push_str(&rule.pattern);
        if rule.scope != "global" {
            out.push(' ');
            out.push_str(&rule.scope);
        }
        if !rule.note.trim().is_empty() {
            out.push_str(" # ");
            out.push_str(rule.note.trim());
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(
        id: i64,
        pattern: &str,
        scope: &str,
        action: RuleAction,
        enabled: bool,
    ) -> AllowlistRule {
        AllowlistRule {
            id,
            pattern: pattern.to_string(),
            scope: scope.to_string(),
            action,
            note: String::new(),
            enabled,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[test]
    fn exact_and_leading_dot_wildcard_matching() {
        assert!(pattern_matches_host("api.telegram.org", "api.telegram.org"));
        assert!(!pattern_matches_host("api.telegram.org", "telegram.org"));
        assert!(!pattern_matches_host(
            "api.telegram.org",
            "sub.api.telegram.org"
        ));

        assert!(pattern_matches_host(".openai.com", "openai.com"));
        assert!(pattern_matches_host(".openai.com", "api.openai.com"));
        assert!(pattern_matches_host(".openai.com", "a.b.openai.com"));
        assert!(!pattern_matches_host(".openai.com", "evilopenai.com"));
        assert!(!pattern_matches_host(".openai.com", "not-openai.com"));
    }

    #[test]
    fn store_respects_enabled_normalization_and_scopes() {
        let store = AllowlistStore::new(vec![
            rule(1, "API.Telegram.ORG.", "global", RuleAction::Allow, true),
            rule(2, ".openai.com", "hermes", RuleAction::Allow, true),
            rule(3, ".github.com", "172.20.0.0/24", RuleAction::Allow, true),
            rule(
                4,
                "disabled.example.com",
                "global",
                RuleAction::Allow,
                false,
            ),
        ]);

        let ip_in: IpAddr = "172.20.0.10".parse().unwrap();
        let ip_out: IpAddr = "172.21.0.10".parse().unwrap();

        assert!(store.is_allowed("api.telegram.org", ip_out, "moneyeasy"));
        assert!(store.is_allowed("API.TELEGRAM.ORG.", ip_out, "moneyeasy"));
        assert!(!store.is_allowed("disabled.example.com", ip_in, "hermes"));

        assert!(store.is_allowed("openai.com", ip_out, "hermes"));
        assert!(store.is_allowed("api.openai.com", ip_out, "Hermes"));
        assert!(!store.is_allowed("api.openai.com", ip_out, "rclone-manager"));

        assert!(store.is_allowed("api.github.com", ip_in, "unknown"));
        assert!(!store.is_allowed("api.github.com", ip_out, "unknown"));

        // Deny by default
        assert!(!store.is_allowed("unlisted.example.org", ip_in, "hermes"));
    }

    #[test]
    fn deny_rules_override_allow_rules_and_default_allow() {
        let store = AllowlistStore::new(vec![
            rule(1, ".example.com", "global", RuleAction::Allow, true),
            rule(2, "ads.example.com", "global", RuleAction::Deny, true),
            rule(3, ".tracker.net", "hermes", RuleAction::Deny, true),
        ]);
        let ip: IpAddr = "172.20.0.10".parse().unwrap();

        assert_eq!(
            store.evaluate("api.example.com", ip, "hermes", false),
            PolicyOutcome::AllowRule
        );
        assert_eq!(
            store.evaluate("ads.example.com", ip, "hermes", true),
            PolicyOutcome::DenyRule
        );
        assert_eq!(
            store.evaluate("a.tracker.net", ip, "hermes", true),
            PolicyOutcome::DenyRule
        );
        assert_eq!(
            store.evaluate("a.tracker.net", ip, "moneyeasy", true),
            PolicyOutcome::AllowDefault
        );
        assert_eq!(
            store.evaluate("a.tracker.net", ip, "moneyeasy", false),
            PolicyOutcome::DenyDefault
        );
    }

    #[test]
    fn pattern_validation_rejects_bad_inputs() {
        assert_eq!(
            normalize_and_validate_pattern(" .OpenAI.Com. ").unwrap(),
            ".openai.com"
        );
        for bad in [
            "",
            ".",
            "..",
            "*.openai.com",
            "https://a.com",
            "a.com:443",
            "-a.com",
            "a-.com",
        ] {
            assert!(
                normalize_and_validate_pattern(bad).is_err(),
                "expected {bad:?} to fail validation"
            );
        }
    }

    #[test]
    fn plaintext_import_export_roundtrip() {
        let input = r#"
# seed file
api.telegram.org # bot API

.openai.com hermes # LLM calls
!.tracker.net # block trackers
*.invalid.com
"#;
        let (entries, errors) = parse_plaintext_allowlist(input);
        assert_eq!(errors.len(), 1);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].pattern, "api.telegram.org");
        assert_eq!(entries[0].action, RuleAction::Allow);
        assert_eq!(entries[0].scope, "global");
        assert_eq!(entries[0].note, "bot API");
        assert_eq!(entries[1].pattern, ".openai.com");
        assert_eq!(entries[1].scope, "hermes");
        assert_eq!(entries[2].pattern, ".tracker.net");
        assert_eq!(entries[2].action, RuleAction::Deny);

        let rules = vec![
            AllowlistRule {
                id: 1,
                pattern: "api.telegram.org".to_string(),
                scope: "global".to_string(),
                action: RuleAction::Allow,
                note: "bot API".to_string(),
                enabled: true,
                created_at: String::new(),
                updated_at: String::new(),
            },
            AllowlistRule {
                id: 2,
                pattern: ".tracker.net".to_string(),
                scope: "hermes".to_string(),
                action: RuleAction::Deny,
                note: "block".to_string(),
                enabled: false,
                created_at: String::new(),
                updated_at: String::new(),
            },
        ];
        let exported = format_plaintext_allowlist(&rules);
        assert!(exported.contains("api.telegram.org # bot API"));
        assert!(exported.contains("# [disabled] !.tracker.net hermes # block"));
    }
}
