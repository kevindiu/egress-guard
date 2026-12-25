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
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;

/// Builds shared runtime state for both the proxy engine and the admin Web UI.
pub async fn init_state(
    db: Database,
    auth: AuthConfig,
    policy: ProxyPolicy,
    resolver: Arc<dyn DnsResolver>,
    rdns_ttl: Duration,
) -> Result<(AppState, ProxyContext), db::DbError> {
    let rules = db.list_allowlist().await?;
    let labels = db.list_source_labels().await?;

    let allowlist = AllowlistStore::new(rules);
    let sources = SourceResolver::new(labels, rdns_ttl);
    let (events_tx, _) = broadcast::channel::<TrafficLog>(1024);
    let ready = Arc::new(AtomicBool::new(false));

    let app_state = AppState {
        db: db.clone(),
        allowlist: allowlist.clone(),
        sources: sources.clone(),
        events_tx: events_tx.clone(),
        auth,
        proxy_ready: ready.clone(),
    };

    let proxy_ctx = ProxyContext {
        allowlist,
        sources,
        db,
        events_tx,
        policy,
        resolver,
        ready,
    };

    Ok((app_state, proxy_ctx))
}
