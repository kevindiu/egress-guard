use crate::db::SourceLabel;
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct CompiledOverride {
    net: IpNet,
    label: String,
}

type RdnsCacheEntry = (Option<String>, Instant);
type RdnsCache = Arc<RwLock<HashMap<IpAddr, RdnsCacheEntry>>>;

const DEFAULT_RDNS_TIMEOUT_MS: u64 = 500;
const DEFAULT_RDNS_CACHE_MAX_ENTRIES: usize = 2048;

#[derive(Clone)]
pub struct SourceResolver {
    overrides: Arc<RwLock<Vec<CompiledOverride>>>,
    rdns_cache: RdnsCache,
    rdns_ttl: Duration,
    rdns_timeout: Duration,
    rdns_cache_max_entries: usize,
    normalize_compose_names: bool,
}

impl SourceResolver {
    pub fn new(
        labels: Vec<SourceLabel>,
        rdns_ttl: Duration,
        normalize_compose_names: bool,
    ) -> Self {
        Self::with_limits(
            labels,
            rdns_ttl,
            Duration::from_millis(DEFAULT_RDNS_TIMEOUT_MS),
            DEFAULT_RDNS_CACHE_MAX_ENTRIES,
            normalize_compose_names,
        )
    }

    pub fn with_limits(
        labels: Vec<SourceLabel>,
        rdns_ttl: Duration,
        rdns_timeout: Duration,
        rdns_cache_max_entries: usize,
        normalize_compose_names: bool,
    ) -> Self {
        let resolver = Self {
            overrides: Arc::new(RwLock::new(Vec::new())),
            rdns_cache: Arc::new(RwLock::new(HashMap::new())),
            rdns_ttl,
            rdns_timeout,
            rdns_cache_max_entries: rdns_cache_max_entries.max(1),
            normalize_compose_names,
        };
        resolver.replace_overrides(labels);
        resolver
    }

    pub fn replace_overrides(&self, labels: Vec<SourceLabel>) {
        let mut compiled: Vec<CompiledOverride> = labels
            .into_iter()
            .filter_map(|l| {
                let net = parse_cidr_or_ip(&l.cidr).ok()?;
                let label = l.label.trim().to_string();
                if label.is_empty() {
                    return None;
                }
                Some(CompiledOverride { net, label })
            })
            .collect();

        // Longest prefix wins (e.g. /32 overrides /24).
        compiled.sort_by_key(|a| std::cmp::Reverse(a.net.prefix_len()));

        if let Ok(mut guard) = self.overrides.write() {
            *guard = compiled;
        }
    }

    pub async fn resolve(&self, ip: IpAddr) -> String {
        if let Some(label) = self.lookup_override(ip) {
            return label;
        }

        if let Some(cached) = self.lookup_cache(ip) {
            return cached.unwrap_or_else(|| ip.to_string());
        }

        let resolved =
            lookup_rdns_short_name(ip, self.rdns_timeout, self.normalize_compose_names).await;
        self.store_cache(ip, resolved.clone());

        resolved.unwrap_or_else(|| ip.to_string())
    }

    fn lookup_override(&self, ip: IpAddr) -> Option<String> {
        let guard = self.overrides.read().ok()?;
        for entry in guard.iter() {
            if entry.net.contains(&ip) {
                return Some(entry.label.clone());
            }
        }
        None
    }

    fn lookup_cache(&self, ip: IpAddr) -> Option<Option<String>> {
        let guard = self.rdns_cache.read().ok()?;
        let (name, expires_at) = guard.get(&ip)?;
        if Instant::now() < *expires_at {
            Some(name.clone())
        } else {
            None
        }
    }

    fn store_cache(&self, ip: IpAddr, value: Option<String>) {
        if self.rdns_ttl.is_zero() {
            return;
        }
        if let Ok(mut guard) = self.rdns_cache.write() {
            // Keep cache bounded in long-running instances.
            if guard.len() > self.rdns_cache_max_entries {
                let now = Instant::now();
                guard.retain(|_, (_, exp)| now < *exp);
            }
            guard.insert(ip, (value, Instant::now() + self.rdns_ttl));
        }
    }
}

pub fn parse_cidr_or_ip(raw: &str) -> Result<IpNet, String> {
    let trimmed = raw.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net.trunc());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    Err(format!("invalid IP or CIDR: {raw:?}"))
}

/// Extracts the container/service name from a reverse DNS hostname.
/// e.g. `hermes.egress_net.` -> `Some("hermes")`.
/// When `normalize_compose` is true, Docker Compose names like
/// `stack-hermes-1` or `stack_rclone-manager_1` are simplified to
/// `hermes` / `rclone-manager`.
pub fn extract_service_name(hostname: &str, ip: IpAddr, normalize_compose: bool) -> Option<String> {
    let clean = hostname.trim().trim_end_matches('.');
    if clean.is_empty() || clean == ip.to_string() {
        return None;
    }
    let first = clean.split('.').next()?.trim();
    if first.is_empty() {
        return None;
    }
    let lower = first.to_ascii_lowercase();
    if normalize_compose {
        Some(simplify_compose_name(&lower))
    } else {
        Some(lower)
    }
}

/// Simplifies Docker Compose v1 (`project_service_1`) and v2 (`project-service-1`)
/// container names to just the service name.
pub fn simplify_compose_name(name: &str) -> String {
    if name.contains('_') {
        let parts: Vec<&str> = name.split('_').collect();
        if parts.len() >= 3
            && !parts[0].is_empty()
            && parts
                .last()
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return parts[1..parts.len() - 1].join("_");
        }
    }

    let parts: Vec<&str> = name.split('-').collect();
    if parts.len() >= 3
        && !parts[0].is_empty()
        && parts
            .last()
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return parts[1..parts.len() - 1].join("-");
    }

    name.to_string()
}

async fn lookup_rdns_short_name(
    ip: IpAddr,
    timeout: Duration,
    normalize_compose: bool,
) -> Option<String> {
    let fut = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&ip).ok());
    let hostname = tokio::time::timeout(timeout, fut).await.ok()?.ok()??;
    extract_service_name(&hostname, ip, normalize_compose)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lbl(id: i64, cidr: &str, label: &str) -> SourceLabel {
        SourceLabel {
            id,
            cidr: cidr.to_string(),
            label: label.to_string(),
            note: String::new(),
            created_at: String::new(),
        }
    }

    #[test]
    fn longest_prefix_override_wins() {
        let resolver = SourceResolver::new(
            vec![
                lbl(1, "172.20.0.0/24", "app-net"),
                lbl(2, "172.20.0.5", "hermes"),
            ],
            Duration::from_secs(60),
            true,
        );

        assert_eq!(
            resolver
                .lookup_override("172.20.0.5".parse().unwrap())
                .as_deref(),
            Some("hermes")
        );
        assert_eq!(
            resolver
                .lookup_override("172.20.0.9".parse().unwrap())
                .as_deref(),
            Some("app-net")
        );
        assert!(
            resolver
                .lookup_override("172.21.0.9".parse().unwrap())
                .is_none()
        );
    }

    #[test]
    fn extracts_docker_service_name_from_ptr() {
        let ip: IpAddr = "172.20.0.5".parse().unwrap();
        assert_eq!(
            extract_service_name("hermes.egress_net.", ip, true).as_deref(),
            Some("hermes")
        );
        assert_eq!(
            extract_service_name("Rclone-Manager.docker.internal", ip, true).as_deref(),
            Some("rclone-manager")
        );
        // Compose v2
        assert_eq!(
            extract_service_name("stack-hermes-1.egress_net.", ip, true).as_deref(),
            Some("hermes")
        );
        assert_eq!(
            extract_service_name("homelab-rclone-manager-1.egress_net.", ip, true).as_deref(),
            Some("rclone-manager")
        );
        // Compose v1
        assert_eq!(
            extract_service_name("stack_rclone-manager_1.egress_net.", ip, true).as_deref(),
            Some("rclone-manager")
        );
        // 2-part names and non-numeric suffixes stay intact
        assert_eq!(
            extract_service_name("worker-1.egress_net.", ip, true).as_deref(),
            Some("worker-1")
        );
        assert_eq!(
            extract_service_name("eg-e2e-hermes.egress_net.", ip, true).as_deref(),
            Some("eg-e2e-hermes")
        );
        // Normalization disabled
        assert_eq!(
            extract_service_name("stack-hermes-1.egress_net.", ip, false).as_deref(),
            Some("stack-hermes-1")
        );
        assert!(extract_service_name("172.20.0.5", ip, true).is_none());
        assert!(extract_service_name("", ip, true).is_none());
    }
}
