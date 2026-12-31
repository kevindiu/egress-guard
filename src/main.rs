use egress_guard::admin::serve_admin;
use egress_guard::allowlist::parse_plaintext_allowlist;
use egress_guard::auth::AuthConfig;
use egress_guard::config::Config;
use egress_guard::db::Database;
use egress_guard::healthcheck::run_healthcheck;
use egress_guard::proxy::serve_proxy;
use egress_guard::ssrf::{ProxyPolicy, SystemDnsResolver};
use egress_guard::{RuntimeOptions, init_state_with_options};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        std::process::exit(run_healthcheck());
    }

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to start tokio runtime");

    if let Err(err) = runtime.block_on(run()) {
        error!(error = %err, "egress-guard exited with error");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cfg = Config::from_env().map_err(|e| format!("configuration error: {e}"))?;

    if cfg.app_password.is_none() {
        warn!("=====================================================================");
        warn!("WARNING: APP_PASSWORD is NOT set! Admin Web UI and API are OPEN!");
        warn!("Set APP_PASSWORD in your environment to require authentication.");
        warn!("=====================================================================");
    }

    if cfg.audit_mode {
        warn!("=====================================================================");
        warn!("AUDIT_MODE is ENABLED: unallowlisted domains will be logged as");
        warn!("WOULD_DENY and allowed through (SSRF & port blocks stay enforced).");
        warn!("=====================================================================");
    }

    let db = Database::open(&cfg.db_path, cfg.log_retention_rows)?;
    info!(
        path = %cfg.db_path.display(),
        journal_mode = %db.journal_mode().await.unwrap_or_default(),
        retention_rows = cfg.log_retention_rows,
        "sqlite database initialized"
    );

    if let Some(seed_path) = &cfg.allowlist_seed_file {
        match std::fs::read_to_string(seed_path) {
            Ok(contents) => {
                let (entries, parse_errors) = parse_plaintext_allowlist(&contents);
                for err in parse_errors {
                    warn!(file = %seed_path.display(), error = %err, "ignoring invalid seed line");
                }
                let seeded = db.seed_if_empty(entries).await?;
                if seeded > 0 {
                    info!(file = %seed_path.display(), count = seeded, "seeded allowlist from file");
                } else {
                    info!(file = %seed_path.display(), "allowlist already populated or seed empty, skipping seed");
                }
            }
            Err(e) => {
                warn!(file = %seed_path.display(), error = %e, "could not read ALLOWLIST_SEED_FILE");
            }
        }
    }

    let auth = AuthConfig::with_ttl(
        cfg.app_password.as_deref(),
        cfg.session_secret.as_deref(),
        cfg.cookie_secure,
        cfg.session_ttl_secs,
    );

    // Persisted UI settings override env defaults when present.
    let default_allow = match db.get_setting("default_action".to_string()).await? {
        Some(v) if v.eq_ignore_ascii_case("allow") => true,
        Some(v) if v.eq_ignore_ascii_case("deny") => false,
        _ => cfg.default_allow,
    };
    let auto_record_domains = match db.get_setting("auto_record_domains".to_string()).await? {
        Some(v) => v.eq_ignore_ascii_case("true"),
        None => cfg.auto_record_domains,
    };
    let audit_mode = match db.get_setting("audit_mode".to_string()).await? {
        Some(v) => v.eq_ignore_ascii_case("true"),
        None => cfg.audit_mode,
    };

    info!(
        default_action = if default_allow { "allow" } else { "deny" },
        auto_record_domains,
        audit_mode,
        http_ports = ?cfg.allowed_http_ports,
        connect_ports = ?cfg.allowed_connect_ports,
        max_concurrent_connections = cfg.max_concurrent_connections,
        header_timeout_secs = cfg.proxy_header_timeout.map(|d| d.as_secs()).unwrap_or(0),
        tunnel_idle_timeout_secs = cfg.proxy_tunnel_idle_timeout.map(|d| d.as_secs()).unwrap_or(0),
        shutdown_drain_secs = cfg.proxy_shutdown_drain.as_secs(),
        admin_bind = %cfg.admin_bind,
        admin_allowed_cidrs = ?cfg.admin_allowed_cidrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "effective proxy policy loaded"
    );

    let policy = ProxyPolicy::with_ports(
        cfg.allowed_http_ports.clone(),
        cfg.allowed_connect_ports.clone(),
        cfg.proxy_connect_timeout,
    );
    let resolver = Arc::new(SystemDnsResolver);

    let (app_state, proxy_ctx) = init_state_with_options(
        db.clone(),
        auth,
        policy,
        resolver,
        RuntimeOptions {
            rdns_ttl: cfg.rdns_ttl,
            rdns_timeout: cfg.rdns_timeout,
            rdns_cache_max_entries: cfg.rdns_cache_max_entries,
            max_concurrent_connections: cfg.max_concurrent_connections,
            header_timeout: cfg.proxy_header_timeout,
            tunnel_idle_timeout: cfg.proxy_tunnel_idle_timeout,
            shutdown_drain_timeout: cfg.proxy_shutdown_drain,
            sse_keepalive: cfg.sse_keepalive,
            audit_mode,
            normalize_compose_names: cfg.normalize_compose_names,
            metrics_public: cfg.metrics_public,
            default_allow,
            auto_record_domains,
            admin_allowed_cidrs: cfg.admin_allowed_cidrs.clone(),
        },
    )
    .await?;

    let proxy_addr = SocketAddr::new(cfg.proxy_bind, cfg.proxy_port);
    let admin_addr = SocketAddr::new(cfg.admin_bind, cfg.admin_port);

    let proxy_listener = TcpListener::bind(proxy_addr).await?;
    let admin_listener = TcpListener::bind(admin_addr).await?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let proxy_task = tokio::spawn(serve_proxy(proxy_listener, proxy_ctx, shutdown_rx.clone()));
    let admin_task = tokio::spawn(serve_admin(admin_listener, app_state, shutdown_rx));

    wait_for_shutdown_signal().await;
    info!("shutdown signal received, stopping servers...");
    let _ = shutdown_tx.send(true);

    let _ = tokio::join!(proxy_task, admin_task);

    if let Err(e) = db.close().await {
        warn!(error = %e, "failed to close sqlite cleanly");
    } else {
        info!("sqlite database closed cleanly");
    }

    Ok(())
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
