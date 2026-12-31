use ipnet::IpNet;
use std::env;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Config {
    pub proxy_bind: IpAddr,
    pub proxy_port: u16,
    pub admin_bind: IpAddr,
    pub admin_port: u16,
    pub admin_allowed_cidrs: Vec<IpNet>,
    pub db_path: PathBuf,
    pub app_password: Option<String>,
    pub session_secret: Option<String>,
    pub session_ttl_secs: i64,
    pub cookie_secure: bool,
    pub allowlist_seed_file: Option<PathBuf>,
    pub log_retention_rows: usize,
    pub rdns_ttl: Duration,
    pub rdns_timeout: Duration,
    pub rdns_cache_max_entries: usize,
    pub proxy_connect_timeout: Duration,
    pub max_concurrent_connections: usize,
    pub proxy_header_timeout: Option<Duration>,
    pub proxy_tunnel_idle_timeout: Option<Duration>,
    pub proxy_shutdown_drain: Duration,
    pub sse_keepalive: Duration,
    pub healthcheck_timeout: Duration,
    pub audit_mode: bool,
    pub normalize_compose_names: bool,
    pub metrics_public: bool,
    pub default_allow: bool,
    pub auto_record_domains: bool,
    pub allowed_http_ports: Vec<u16>,
    pub allowed_connect_ports: Vec<u16>,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let proxy_bind_raw = env_string("PROXY_BIND").unwrap_or_else(|| "0.0.0.0".to_string());
        let proxy_bind = parse_bind_addr("PROXY_BIND", &proxy_bind_raw)?;
        let proxy_port = env_parse("PROXY_PORT", 3128u16)?;
        let (admin_bind_key, admin_bind_raw) = match env_string("ADMIN_BIND_ADDR") {
            Some(v) => ("ADMIN_BIND_ADDR", v),
            None => match env_string("ADMIN_BIND") {
                Some(v) => ("ADMIN_BIND", v),
                None => ("ADMIN_BIND_ADDR", "0.0.0.0".to_string()),
            },
        };
        let admin_bind = parse_bind_addr(admin_bind_key, &admin_bind_raw)?;
        let admin_port = env_parse("ADMIN_PORT", 8087u16)?;
        let admin_allowed_cidrs = match env_string("ADMIN_ALLOWED_CIDRS") {
            None => Vec::new(),
            Some(raw) => parse_allowed_cidrs("ADMIN_ALLOWED_CIDRS", &raw)?,
        };
        let db_path = env_string("DB_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/data/egress-guard.db"));
        let app_password = env_string("APP_PASSWORD");
        let session_secret = env_string("SESSION_SECRET");
        let session_ttl_secs = env_min("SESSION_TTL_SECS", 7 * 24 * 60 * 60i64, 60)?;
        let cookie_secure = env_bool("COOKIE_SECURE", false)?;
        let allowlist_seed_file = env_string("ALLOWLIST_SEED_FILE").map(PathBuf::from);
        let log_retention_rows = env_parse("LOG_RETENTION_ROWS", 10_000usize)?;
        let rdns_ttl_secs = env_parse("RDNS_TTL_SECS", 60u64)?;
        let rdns_timeout_ms = env_min("RDNS_TIMEOUT_MS", 500u64, 1)?;
        let rdns_cache_max_entries = env_min("RDNS_CACHE_MAX_ENTRIES", 2048usize, 1)?;
        let proxy_connect_timeout_secs = env_parse("PROXY_CONNECT_TIMEOUT_SECS", 10u64)?;
        let max_concurrent_connections = env_min("MAX_CONCURRENT_CONNECTIONS", 512usize, 1)?;
        let proxy_header_timeout_secs = env_parse("PROXY_HEADER_TIMEOUT_SECS", 30u64)?;
        let proxy_tunnel_idle_timeout_secs = env_parse("PROXY_TUNNEL_IDLE_TIMEOUT_SECS", 300u64)?;
        let proxy_shutdown_drain_secs = env_parse("PROXY_SHUTDOWN_DRAIN_SECS", 5u64)?;
        let sse_keepalive_secs = env_min("SSE_KEEPALIVE_SECS", 15u64, 1)?;
        let healthcheck_timeout_secs = env_min("HEALTHCHECK_TIMEOUT_SECS", 3u64, 1)?;
        let audit_mode = env_bool("AUDIT_MODE", false)?;
        let normalize_compose_names = env_bool("NORMALIZE_COMPOSE_NAMES", true)?;
        let metrics_public = env_bool("METRICS_PUBLIC", false)?;
        let default_allow = env_default_action("DEFAULT_ACTION", false)?;
        let auto_record_domains = env_bool("AUTO_RECORD_DOMAINS", false)?;
        let allowed_http_ports = env_ports("ALLOWED_HTTP_PORTS", &[80, 443])?;
        let allowed_connect_ports = env_ports("ALLOWED_CONNECT_PORTS", &[443])?;

        Ok(Self {
            proxy_bind,
            proxy_port,
            admin_bind,
            admin_port,
            admin_allowed_cidrs,
            db_path,
            app_password,
            session_secret,
            session_ttl_secs,
            cookie_secure,
            allowlist_seed_file,
            log_retention_rows,
            rdns_ttl: Duration::from_secs(rdns_ttl_secs),
            rdns_timeout: Duration::from_millis(rdns_timeout_ms),
            rdns_cache_max_entries,
            proxy_connect_timeout: Duration::from_secs(proxy_connect_timeout_secs),
            max_concurrent_connections,
            proxy_header_timeout: optional_secs(proxy_header_timeout_secs),
            proxy_tunnel_idle_timeout: optional_secs(proxy_tunnel_idle_timeout_secs),
            proxy_shutdown_drain: Duration::from_secs(proxy_shutdown_drain_secs),
            sse_keepalive: Duration::from_secs(sse_keepalive_secs),
            healthcheck_timeout: Duration::from_secs(healthcheck_timeout_secs),
            audit_mode,
            normalize_compose_names,
            metrics_public,
            default_allow,
            auto_record_domains,
            allowed_http_ports,
            allowed_connect_ports,
        })
    }
}

fn optional_secs(secs: u64) -> Option<Duration> {
    if secs == 0 {
        None
    } else {
        Some(Duration::from_secs(secs))
    }
}

fn env_string(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.is_empty())
}

fn env_parse<T>(key: &str, default: T) -> Result<T, String>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    match env_string(key) {
        None => Ok(default),
        Some(raw) => raw
            .trim()
            .parse::<T>()
            .map_err(|e| format!("invalid value for {key} ({raw:?}): {e}")),
    }
}

fn env_min<T>(key: &str, default: T, min: T) -> Result<T, String>
where
    T: std::str::FromStr + PartialOrd + std::fmt::Display + Copy,
    T::Err: std::fmt::Display,
{
    let val = env_parse(key, default)?;
    if val < min {
        return Err(format!("invalid value for {key} ({val}): must be >= {min}"));
    }
    Ok(val)
}

fn env_bool(key: &str, default: bool) -> Result<bool, String> {
    match env_string(key) {
        None => Ok(default),
        Some(raw) => parse_bool(key, &raw),
    }
}

fn parse_bool(key: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean for {key}: {raw:?}")),
    }
}

fn env_default_action(key: &str, default_allow: bool) -> Result<bool, String> {
    match env_string(key) {
        None => Ok(default_allow),
        Some(raw) => parse_default_action(key, &raw),
    }
}

fn parse_default_action(key: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" => Ok(true),
        "deny" => Ok(false),
        _ => Err(format!(
            "invalid value for {key} ({raw:?}): expected 'allow' or 'deny'"
        )),
    }
}

fn env_ports(key: &str, defaults: &[u16]) -> Result<Vec<u16>, String> {
    match env_string(key) {
        None => Ok(defaults.to_vec()),
        Some(raw) => parse_ports(key, &raw),
    }
}

fn parse_ports(key: &str, raw: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for item in raw.split(',') {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        let p = t
            .parse::<u16>()
            .map_err(|e| format!("invalid port in {key} ({t:?}): {e}"))?;
        if p == 0 {
            return Err(format!("port 0 is not allowed in {key}"));
        }
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    if ports.is_empty() {
        return Err(format!("{key} must contain at least one valid port"));
    }
    Ok(ports)
}

pub fn parse_bind_addr(key: &str, raw: &str) -> Result<IpAddr, String> {
    let trimmed = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if trimmed.is_empty() {
        return Err(format!("invalid bind address for {key} ({raw:?}): empty"));
    }
    trimmed
        .parse::<IpAddr>()
        .map_err(|e| format!("invalid bind address for {key} ({raw:?}): {e}"))
}

pub fn parse_allowed_cidrs(key: &str, raw: &str) -> Result<Vec<IpNet>, String> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut cidrs = Vec::new();
    for item in raw.split(',') {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        let net = t
            .parse::<IpNet>()
            .map_err(|e| format!("invalid CIDR in {key} ({t:?}): {e}"))?
            .trunc();
        if !cidrs.contains(&net) {
            cidrs.push(net);
        }
    }
    if cidrs.is_empty() {
        return Err(format!(
            "{key} must contain at least one valid CIDR when set"
        ));
    }
    Ok(cidrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ports_and_rejects_invalid_values() {
        assert_eq!(
            parse_ports("P", "80, 443, 8080, 443").unwrap(),
            vec![80, 443, 8080]
        );
        assert!(parse_ports("P", "").is_err());
        assert!(parse_ports("P", "0,80").is_err());
        assert!(parse_ports("P", "abc").is_err());
        assert!(parse_ports("P", "70000").is_err());
    }

    #[test]
    fn parses_default_action_and_optional_secs() {
        assert!(parse_default_action("DEFAULT_ACTION", "ALLOW").unwrap());
        assert!(!parse_default_action("DEFAULT_ACTION", "deny").unwrap());
        assert!(parse_default_action("DEFAULT_ACTION", "audit").is_err());

        assert_eq!(optional_secs(0), None);
        assert_eq!(optional_secs(30), Some(Duration::from_secs(30)));
    }

    #[test]
    fn parses_bind_addr() {
        assert_eq!(
            parse_bind_addr("ADMIN_BIND_ADDR", "0.0.0.0").unwrap(),
            "0.0.0.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_bind_addr("ADMIN_BIND_ADDR", " 172.30.0.2 ").unwrap(),
            "172.30.0.2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_bind_addr("ADMIN_BIND_ADDR", "::").unwrap(),
            "::".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            parse_bind_addr("ADMIN_BIND_ADDR", "[::1]").unwrap(),
            "::1".parse::<IpAddr>().unwrap()
        );
        assert!(parse_bind_addr("ADMIN_BIND_ADDR", "").is_err());
        assert!(parse_bind_addr("ADMIN_BIND_ADDR", "not-an-ip").is_err());
    }

    #[test]
    fn parses_allowed_cidrs_and_rejects_invalid_values() {
        assert!(
            parse_allowed_cidrs("ADMIN_ALLOWED_CIDRS", "")
                .unwrap()
                .is_empty()
        );
        assert!(
            parse_allowed_cidrs("ADMIN_ALLOWED_CIDRS", "   ")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            parse_allowed_cidrs("ADMIN_ALLOWED_CIDRS", "172.30.0.5/24").unwrap(),
            vec!["172.30.0.0/24".parse::<IpNet>().unwrap()]
        );
        assert_eq!(
            parse_allowed_cidrs(
                "ADMIN_ALLOWED_CIDRS",
                "172.30.0.0/24, fd00:1::1/64, 172.30.0.0/24"
            )
            .unwrap(),
            vec![
                "172.30.0.0/24".parse::<IpNet>().unwrap(),
                "fd00:1::/64".parse::<IpNet>().unwrap(),
            ]
        );
        assert!(parse_allowed_cidrs("ADMIN_ALLOWED_CIDRS", ",").is_err());
        assert!(parse_allowed_cidrs("ADMIN_ALLOWED_CIDRS", "172.30.0.0/33").is_err());
        assert!(parse_allowed_cidrs("ADMIN_ALLOWED_CIDRS", "172.30.0.1").is_err());
        assert!(parse_allowed_cidrs("ADMIN_ALLOWED_CIDRS", "bad-cidr").is_err());
    }
}
