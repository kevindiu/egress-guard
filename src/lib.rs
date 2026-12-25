pub mod admin;
pub mod allowlist;
pub mod auth;
pub mod config;
pub mod db;
pub mod healthcheck;
pub mod proxy;
pub mod source;
pub mod ssrf;

use crate::admin::AppState;
use crate::allowlist::AllowlistStore;
use crate::auth::AuthConfig;
use crate::db::{Database, TrafficLog};
use crate::proxy::ProxyContext;
use crate::source::SourceResolver;
use crate::ssrf::{DnsResolver, ProxyPolicy};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;

#[derive(Debug, Clone)]
pub struct RuntimeOptions {
    pub rdns_ttl: Duration,
    pub audit_mode: bool,
    pub normalize_compose_names: bool,
    pub metrics_public: bool,
    pub default_allow: bool,
    pub auto_record_domains: bool,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self {
            rdns_ttl: Duration::from_secs(60),
            audit_mode: false,
            normalize_compose_names: true,
            metrics_public: false,
            default_allow: false,
            auto_record_domains: false,
        }
    }
}

/// Builds shared runtime state for both the proxy engine and the admin Web UI.
pub async fn init_state(
    db: Database,
    auth: AuthConfig,
    policy: ProxyPolicy,
    resolver: Arc<dyn DnsResolver>,
    rdns_ttl: Duration,
) -> Result<(AppState, ProxyContext), db::DbError> {
    init_state_with_options(
        db,
        auth,
        policy,
        resolver,
        RuntimeOptions {
            rdns_ttl,
            ..Default::default()
        },
    )
    .await
}

/// Builds shared runtime state with explicit operational options.
pub async fn init_state_with_options(
    db: Database,
    auth: AuthConfig,
    policy: ProxyPolicy,
    resolver: Arc<dyn DnsResolver>,
    options: RuntimeOptions,
) -> Result<(AppState, ProxyContext), db::DbError> {
    let rules = db.list_allowlist().await?;
    let labels = db.list_source_labels().await?;

    let allowlist = AllowlistStore::new(rules);
    let sources = SourceResolver::new(labels, options.rdns_ttl, options.normalize_compose_names);
    let (events_tx, _) = broadcast::channel::<TrafficLog>(1024);
    let ready = Arc::new(AtomicBool::new(false));
    let audit_mode = Arc::new(AtomicBool::new(options.audit_mode));
    let default_allow = Arc::new(AtomicBool::new(options.default_allow));
    let auto_record_domains = Arc::new(AtomicBool::new(options.auto_record_domains));
    let active_connections = Arc::new(AtomicU64::new(0));
    let active_tunnels = Arc::new(AtomicU64::new(0));

    let app_state = AppState {
        db: db.clone(),
        allowlist: allowlist.clone(),
        sources: sources.clone(),
        events_tx: events_tx.clone(),
        auth,
        proxy_ready: ready.clone(),
        audit_mode: audit_mode.clone(),
        default_allow: default_allow.clone(),
        auto_record_domains: auto_record_domains.clone(),
        active_connections: active_connections.clone(),
        active_tunnels: active_tunnels.clone(),
        metrics_public: options.metrics_public,
        allowed_http_ports: policy.http_ports.clone(),
        allowed_connect_ports: policy.connect_ports.clone(),
    };

    let proxy_ctx = ProxyContext {
        allowlist,
        sources,
        db,
        events_tx,
        policy,
        resolver,
        ready,
        audit_mode,
        default_allow,
        auto_record_domains,
        active_connections,
        active_tunnels,
    };

    Ok((app_state, proxy_ctx))
}
