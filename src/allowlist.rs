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
    #[serde(alias = "scope")]
    pub client: String,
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
    pub client: String,
    pub action: RuleAction,
    pub note: String,
}

#[derive(Debug, Clone)]
enum CompiledClient {
    Global,
    Cidr(IpNet),
    Name(String),
}

#[derive(Debug, Clone)]
struct CompiledRule {
    pattern: String,
    client: CompiledClient,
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
                let client_str = normalize_client(&r.client).ok()?;
                let client = compile_client(&client_str);
                Some(CompiledRule {
                    pattern,
                    client,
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
    ///
    /// If `source_name` failed reverse-DNS resolution and fell back to a raw IP,
    /// only global (`*`) rules or rules explicitly scoped to that IP/CIDR match —
    /// named service rules never match an unresolved IP.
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
        let source_ip = crate::ssrf::normalize_ip(source_ip);
        let norm_source_name = source_name.trim().to_ascii_lowercase();
        let source_name_is_ip = norm_source_name.parse::<IpAddr>().is_ok();

        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(_) => return PolicyOutcome::DenyDefault,
        };

        let mut matched_allow = false;
        for rule in guard.iter() {
            if !pattern_matches_host(&rule.pattern, &norm_host) {
                continue;
            }
            let client_matches = match &rule.client {
                CompiledClient::Global => true,
                CompiledClient::Cidr(net) => net.contains(&source_ip),
                CompiledClient::Name(name) => {
                    !norm_source_name.is_empty() && !source_name_is_ip && norm_source_name == *name
                }
            };
            if !client_matches {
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

fn compile_client(client: &str) -> CompiledClient {
    if client.is_empty() || client == "*" || client.eq_ignore_ascii_case("global") {
        return CompiledClient::Global;
    }
    if let Ok(net) = client.parse::<IpNet>() {
        return CompiledClient::Cidr(net.trunc());
    }
    if let Ok(ip) = client.parse::<IpAddr>() {
        return CompiledClient::Cidr(IpNet::from(crate::ssrf::normalize_ip(ip)));
    }
    CompiledClient::Name(client.to_ascii_lowercase())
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
    if !check.contains('.') && check.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("invalid domain pattern: {raw:?}"));
    }
    for label in check.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return Err(format!("invalid domain label in pattern: {raw:?}"));
        }
    }

    Ok(p.to_string())
}

pub fn normalize_client(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("global") {
        return Ok("*".to_string());
    }
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net.trunc().to_string());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(crate::ssrf::normalize_ip(ip).to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "."
        || lower == ".."
        || lower.len() > 128
        || !lower
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(format!("invalid client scope: {raw:?}"));
    }
    Ok(lower)
}

fn parse_client_list(raw: &str) -> Result<Vec<String>, String> {
    if raw.trim().is_empty() {
        return Err("client scope cannot be empty".to_string());
    }
    let mut clients = Vec::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            return Err(format!("empty client name in {raw:?}"));
        }
        let norm = normalize_client(trimmed)?;
        if !clients.contains(&norm) {
            clients.push(norm);
        }
    }
    Ok(clients)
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
/// - Prefix a pattern (or rule) with `!` to create a `DENY` rule.
/// - Supported forms:
///   - `api.telegram.org` (global `*`)
///   - `.openai.com # optional note` (global `*`)
///   - `rclone-manager:.amazonaws.com` (single client)
///   - `hermes,moneyeasy:.openai.com` (multi-client, expands into one rule per client)
///   - `hermes:!.tracker.net` or `!hermes:.tracker.net` (scoped deny rule)
///   - `.openai.com hermes # backwards-compatible space-separated client scope`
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
        let first = parts.next().unwrap_or("");
        let second = parts.next();
        if parts.next().is_some() {
            errors.push(format!("line {line_no}: too many columns"));
            continue;
        }

        let (clients, action, raw_pattern) = if first.contains(':') {
            if second.is_some() {
                errors.push(format!(
                    "line {line_no}: cannot combine client:domain syntax with a second scope column"
                ));
                continue;
            }
            let (raw_clients_part, raw_pattern_part) = first.rsplit_once(':').unwrap();
            let (clients_deny, clients_str) = match raw_clients_part.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, raw_clients_part),
            };
            let (pattern_deny, pattern_str) = match raw_pattern_part.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, raw_pattern_part),
            };
            if clients_deny && pattern_deny {
                errors.push(format!("line {line_no}: duplicate '!' deny prefix"));
                continue;
            }
            let clients = match parse_client_list(clients_str) {
                Ok(c) => c,
                Err(e) => {
                    errors.push(format!("line {line_no}: {e}"));
                    continue;
                }
            };
            let action = if clients_deny || pattern_deny {
                RuleAction::Deny
            } else {
                RuleAction::Allow
            };
            (clients, action, pattern_str)
        } else {
            let (action, raw_pattern) = if let Some(rest) = first.strip_prefix('!') {
                (RuleAction::Deny, rest)
            } else {
                (RuleAction::Allow, first)
            };
            let clients = match second {
                None => vec!["*".to_string()],
                Some(raw_scope) => match parse_client_list(raw_scope) {
                    Ok(c) => c,
                    Err(e) => {
                        errors.push(format!("line {line_no}: {e}"));
                        continue;
                    }
                },
            };
            (clients, action, raw_pattern)
        };

        let pattern = match normalize_and_validate_pattern(raw_pattern) {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("line {line_no}: {e}"));
                continue;
            }
        };

        for client in clients {
            entries.push(ImportEntry {
                pattern: pattern.clone(),
                client,
                action,
                note: note.clone(),
            });
        }
    }

    (entries, errors)
}

pub fn format_plaintext_allowlist(rules: &[AllowlistRule]) -> String {
    let mut out =
        String::from("# egress-guard rules\n# format: [client[,client2]:][!]domain [# note]\n\n");
    for rule in rules {
        if !rule.enabled {
            out.push_str("# [disabled] ");
        }
        let client = rule.client.trim();
        if !client.is_empty() && client != "*" && !client.eq_ignore_ascii_case("global") {
            out.push_str(client);
            out.push(':');
        }
        if rule.action == RuleAction::Deny {
            out.push('!');
        }
        out.push_str(&rule.pattern);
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
        client: &str,
        action: RuleAction,
        enabled: bool,
    ) -> AllowlistRule {
        AllowlistRule {
            id,
            pattern: pattern.to_string(),
            client: client.to_string(),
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
            rule(1, "API.Telegram.ORG.", "*", RuleAction::Allow, true),
            rule(2, ".openai.com", "hermes", RuleAction::Allow, true),
            rule(3, ".github.com", "172.20.0.0/24", RuleAction::Allow, true),
            rule(4, "disabled.example.com", "*", RuleAction::Allow, false),
            rule(5, ".huggingface.co", "172.21.0.42", RuleAction::Allow, true),
        ]);

        let ip_in: IpAddr = "172.20.0.10".parse().unwrap();
        let ip_out: IpAddr = "172.21.0.10".parse().unwrap();
        let ip_explicit: IpAddr = "172.21.0.42".parse().unwrap();

        assert!(store.is_allowed("api.telegram.org", ip_out, "moneyeasy"));
        assert!(store.is_allowed("API.TELEGRAM.ORG.", ip_out, "moneyeasy"));
        assert!(!store.is_allowed("disabled.example.com", ip_in, "hermes"));

        assert!(store.is_allowed("openai.com", ip_out, "hermes"));
        assert!(store.is_allowed("api.openai.com", ip_out, "Hermes"));
        assert!(!store.is_allowed("api.openai.com", ip_out, "rclone-manager"));

        // Unresolved client falling back to raw IP only matches `*` or explicit IP/CIDR rules
        assert!(store.is_allowed("api.telegram.org", ip_out, "172.21.0.10"));
        assert!(!store.is_allowed("api.openai.com", ip_out, "172.21.0.10"));
        assert!(!store.is_allowed("api.openai.com", ip_out, ""));
        assert!(store.is_allowed("cdn.huggingface.co", ip_explicit, "172.21.0.42"));
        assert!(!store.is_allowed("cdn.huggingface.co", ip_out, "172.21.0.10"));

        assert!(store.is_allowed("api.github.com", ip_in, "unknown"));
        assert!(!store.is_allowed("api.github.com", ip_out, "unknown"));

        // Deny by default
        assert!(!store.is_allowed("unlisted.example.org", ip_in, "hermes"));
    }

    #[test]
    fn duplicate_domain_across_clients_is_isolated() {
        let store = AllowlistStore::new(vec![
            rule(1, ".openai.com", "hermes", RuleAction::Allow, true),
            rule(2, ".openai.com", "moneyeasy", RuleAction::Allow, true),
            rule(
                3,
                ".huggingface.co",
                "immich-machine-learning",
                RuleAction::Allow,
                true,
            ),
        ]);
        let ip: IpAddr = "172.20.0.10".parse().unwrap();

        assert!(store.is_allowed("api.openai.com", ip, "hermes"));
        assert!(store.is_allowed("api.openai.com", ip, "moneyeasy"));
        assert!(!store.is_allowed("api.openai.com", ip, "immich-machine-learning"));
        assert!(store.is_allowed("huggingface.co", ip, "immich-machine-learning"));
        assert!(!store.is_allowed("huggingface.co", ip, "hermes"));
    }

    #[test]
    fn deny_rules_override_allow_rules_and_default_allow() {
        let store = AllowlistStore::new(vec![
            rule(1, ".example.com", "*", RuleAction::Allow, true),
            rule(2, "ads.example.com", "*", RuleAction::Deny, true),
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
            "443",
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
    fn plaintext_import_export_supports_global_single_and_multi_client() {
        let input = r#"
# seed file
api.telegram.org # bot API

rclone-manager:.amazonaws.com # cloud backups
hermes,moneyeasy:.openai.com # shared LLM
immich-machine-learning:.huggingface.co
hermes:!.tracker.net # deny for hermes
!moneyeasy:.ads.example.com
.legacy.example.com hermes # legacy space syntax
a.com:443
:.openai.com
hermes,:.openai.com
*.invalid.com
"#;
        let (entries, errors) = parse_plaintext_allowlist(input);
        assert_eq!(errors.len(), 4, "errors: {errors:?}");
        assert_eq!(entries.len(), 8);

        assert_eq!(entries[0].client, "*");
        assert_eq!(entries[0].pattern, "api.telegram.org");
        assert_eq!(entries[0].action, RuleAction::Allow);
        assert_eq!(entries[0].note, "bot API");

        assert_eq!(entries[1].client, "rclone-manager");
        assert_eq!(entries[1].pattern, ".amazonaws.com");
        assert_eq!(entries[1].note, "cloud backups");

        assert_eq!(entries[2].client, "hermes");
        assert_eq!(entries[2].pattern, ".openai.com");
        assert_eq!(entries[3].client, "moneyeasy");
        assert_eq!(entries[3].pattern, ".openai.com");

        assert_eq!(entries[4].client, "immich-machine-learning");
        assert_eq!(entries[4].pattern, ".huggingface.co");

        assert_eq!(entries[5].client, "hermes");
        assert_eq!(entries[5].pattern, ".tracker.net");
        assert_eq!(entries[5].action, RuleAction::Deny);

        assert_eq!(entries[6].client, "moneyeasy");
        assert_eq!(entries[6].pattern, ".ads.example.com");
        assert_eq!(entries[6].action, RuleAction::Deny);

        assert_eq!(entries[7].client, "hermes");
        assert_eq!(entries[7].pattern, ".legacy.example.com");
        assert_eq!(entries[7].action, RuleAction::Allow);

        let rules = vec![
            AllowlistRule {
                id: 1,
                pattern: "api.telegram.org".to_string(),
                client: "*".to_string(),
                action: RuleAction::Allow,
                note: "bot API".to_string(),
                enabled: true,
                created_at: String::new(),
                updated_at: String::new(),
            },
            AllowlistRule {
                id: 2,
                pattern: ".tracker.net".to_string(),
                client: "hermes".to_string(),
                action: RuleAction::Deny,
                note: "block".to_string(),
                enabled: false,
                created_at: String::new(),
                updated_at: String::new(),
            },
        ];
        let exported = format_plaintext_allowlist(&rules);
        assert!(exported.contains("api.telegram.org # bot API"));
        assert!(exported.contains("# [disabled] hermes:!.tracker.net # block"));
    }
}
