use std::env;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Config {
    pub proxy_bind: String,
    pub proxy_port: u16,
    pub admin_bind: String,
    pub admin_port: u16,
    pub db_path: PathBuf,
    pub app_password: Option<String>,
    pub session_secret: Option<String>,
    pub cookie_secure: bool,
    pub allowlist_seed_file: Option<PathBuf>,
    pub log_retention_rows: usize,
    pub rdns_ttl: Duration,
    pub proxy_connect_timeout: Duration,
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
        let proxy_bind = env_string("PROXY_BIND").unwrap_or_else(|| "0.0.0.0".to_string());
        let proxy_port = env_parse("PROXY_PORT", 3128u16)?;
        let admin_bind = env_string("ADMIN_BIND").unwrap_or_else(|| "0.0.0.0".to_string());
        let admin_port = env_parse("ADMIN_PORT", 8087u16)?;
        let db_path = env_string("DB_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/data/egress-guard.db"));
        let app_password = env_string("APP_PASSWORD");
        let session_secret = env_string("SESSION_SECRET");
        let cookie_secure = env_bool("COOKIE_SECURE", false)?;
        let allowlist_seed_file = env_string("ALLOWLIST_SEED_FILE").map(PathBuf::from);
        let log_retention_rows = env_parse("LOG_RETENTION_ROWS", 10_000usize)?;
        let rdns_ttl_secs = env_parse("RDNS_TTL_SECS", 60u64)?;
        let proxy_connect_timeout_secs = env_parse("PROXY_CONNECT_TIMEOUT_SECS", 10u64)?;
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
            db_path,
            app_password,
            session_secret,
            cookie_secure,
            allowlist_seed_file,
            log_retention_rows,
            rdns_ttl: Duration::from_secs(rdns_ttl_secs),
            proxy_connect_timeout: Duration::from_secs(proxy_connect_timeout_secs),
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

fn env_bool(key: &str, default: bool) -> Result<bool, String> {
    match env_string(key) {
        None => Ok(default),
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(format!("invalid boolean for {key}: {raw:?}")),
        },
    }
}

fn env_default_action(key: &str, default_allow: bool) -> Result<bool, String> {
    match env_string(key) {
        None => Ok(default_allow),
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "allow" => Ok(true),
            "deny" => Ok(false),
            _ => Err(format!(
                "invalid value for {key} ({raw:?}): expected 'allow' or 'deny'"
            )),
        },
    }
}

fn env_ports(key: &str, defaults: &[u16]) -> Result<Vec<u16>, String> {
    match env_string(key) {
        None => Ok(defaults.to_vec()),
        Some(raw) => {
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
    }
}
