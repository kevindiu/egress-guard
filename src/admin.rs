use crate::allowlist::{
    AllowlistStore, RuleAction, format_plaintext_allowlist, normalize_and_validate_pattern,
    normalize_client, parse_plaintext_allowlist,
};
use crate::auth::{AuthConfig, auth_middleware};
use crate::db::{Database, DbError, LogFilter, TrafficLog};
use crate::source::{SourceResolver, parse_cidr_or_ip};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use ipnet::IpNet;
use rust_embed::RustEmbed;
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tracing::info;

#[derive(RustEmbed)]
#[folder = "ui/"]
struct UiAssets;

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub allowlist: AllowlistStore,
    pub sources: SourceResolver,
    pub events_tx: broadcast::Sender<TrafficLog>,
    pub auth: AuthConfig,
    pub proxy_ready: Arc<AtomicBool>,
    pub audit_mode: Arc<AtomicBool>,
    pub default_allow: Arc<AtomicBool>,
    pub auto_record_domains: Arc<AtomicBool>,
    pub active_connections: Arc<AtomicU64>,
    pub active_tunnels: Arc<AtomicU64>,
    pub metrics_public: bool,
    pub allowed_http_ports: Vec<u16>,
    pub allowed_connect_ports: Vec<u16>,
    pub max_concurrent_connections: usize,
    pub header_timeout: Option<Duration>,
    pub tunnel_idle_timeout: Option<Duration>,
    pub shutdown_drain_timeout: Duration,
    pub sse_keepalive: Duration,
    pub admin_allowed_cidrs: Vec<IpNet>,
}

impl AppState {
    pub async fn reload_allowlist(&self) -> Result<(), DbError> {
        let rules = self.db.list_allowlist().await?;
        self.allowlist.replace(rules);
        Ok(())
    }

    pub async fn reload_sources(&self) -> Result<(), DbError> {
        let labels = self.db.list_source_labels().await?;
        self.sources.replace_overrides(labels);
        Ok(())
    }
}

/// Returns `true` if `peer_ip` is permitted to access the Admin HTTP server.
/// When `allowed_cidrs` is empty, all peer IPs are allowed.
/// Loopback (`127.0.0.0/8`, `::1/128`) is always allowed so the built-in healthcheck works.
pub fn is_admin_peer_allowed(peer_ip: IpAddr, allowed_cidrs: &[IpNet]) -> bool {
    if allowed_cidrs.is_empty() {
        return true;
    }
    let ip = crate::ssrf::normalize_ip(peer_ip);
    if ip.is_loopback() {
        return true;
    }
    allowed_cidrs.iter().any(|net| net.contains(&ip))
}

/// Middleware enforcing `ADMIN_ALLOWED_CIDRS` strictly against the direct TCP peer IP.
/// Never reads `X-Forwarded-For`, `X-Real-IP`, or `Forwarded`.
async fn admin_cidr_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if state.admin_allowed_cidrs.is_empty() {
        return next.run(req).await;
    }

    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());

    let allowed = peer_ip
        .map(|ip| is_admin_peer_allowed(ip, &state.admin_allowed_cidrs))
        .unwrap_or(false);

    if allowed {
        return next.run(req).await;
    }

    tracing::warn!(
        peer = ?peer_ip,
        path = %req.uri().path(),
        "rejected admin request from disallowed peer IP"
    );

    if req.uri().path().starts_with("/api/") {
        (StatusCode::FORBIDDEN, Json(json!({ "error": "forbidden" }))).into_response()
    } else {
        (StatusCode::FORBIDDEN, "forbidden\n").into_response()
    }
}

pub fn build_router(state: AppState) -> Router {
    let metrics_public = state.metrics_public;

    let mut protected = Router::new()
        .route("/", get(serve_index))
        .route("/app.js", get(serve_app_js))
        .route("/api/events", get(api_events))
        .route("/api/logs", get(api_logs).delete(api_logs_clear))
        .route("/api/logs/export", get(api_logs_export))
        .route("/api/stats", get(api_stats))
        .route(
            "/api/settings",
            get(api_settings_get).patch(api_settings_update),
        )
        .route("/api/metrics", get(api_metrics))
        .route(
            "/api/allowlist",
            get(api_allowlist_list).post(api_allowlist_create),
        )
        .route("/api/allowlist/import", post(api_allowlist_import))
        .route("/api/allowlist/export", get(api_allowlist_export))
        .route(
            "/api/allowlist/{id}",
            patch(api_allowlist_update).delete(api_allowlist_delete),
        )
        .route(
            "/api/sources",
            get(api_sources_list).post(api_sources_create),
        )
        .route("/api/sources/{id}", delete(api_sources_delete));

    if !metrics_public {
        protected = protected.route("/metrics", get(api_metrics));
    }

    let protected = protected.route_layer(middleware::from_fn_with_state(
        state.clone(),
        auth_middleware,
    ));

    let mut public = Router::new()
        .route("/api/health", get(api_health))
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/login", post(api_auth_login))
        .route("/api/auth/logout", post(api_auth_logout))
        .route("/login", get(serve_login))
        .route("/style.css", get(serve_style_css));

    if metrics_public {
        public = public.route("/metrics", get(api_metrics));
    }

    public
        .merge(protected)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            admin_cidr_middleware,
        ))
        .with_state(state)
}

pub async fn serve_admin(
    listener: TcpListener,
    state: AppState,
    mut shutdown: watch::Receiver<bool>,
) {
    if let Ok(local) = listener.local_addr() {
        info!(addr = %local, "admin web UI listening");
    }

    let app = build_router(state);
    let res = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = shutdown.changed().await;
    })
    .await;

    if let Err(e) = res {
        tracing::error!(error = %e, "admin server error");
    }
    info!("admin web UI stopped");
}

async fn api_health(State(state): State<AppState>) -> Response {
    let db_ok = state.db.health_check().await.is_ok();
    let proxy_ok = state.proxy_ready.load(Ordering::Acquire);
    let status = if db_ok && proxy_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "status": if db_ok && proxy_ok { "ok" } else { "degraded" },
            "db": db_ok,
            "proxy": proxy_ok,
            "active_rules": state.allowlist.active_count(),
        })),
    )
        .into_response()
}

async fn api_auth_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let auth_required = state.auth.is_enabled();
    let authenticated = if !auth_required {
        true
    } else {
        headers
            .get(header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .map(|h| state.auth.verify_cookie_header(h))
            .unwrap_or(false)
    };

    Json(json!({
        "auth_required": auth_required,
        "authenticated": authenticated,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct LoginRequest {
    password: String,
}

async fn api_auth_login(
    State(state): State<AppState>,
    Json(payload): Json<LoginRequest>,
) -> Response {
    if !state.auth.is_enabled() {
        return Json(json!({ "ok": true, "auth_required": false })).into_response();
    }

    if !state.auth.verify_password(&payload.password) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid password" })),
        )
            .into_response();
    }

    let cookie = state.auth.issue_session_cookie();
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        headers.insert(header::SET_COOKIE, val);
    }

    (StatusCode::OK, headers, Json(json!({ "ok": true }))).into_response()
}

async fn api_auth_logout(State(state): State<AppState>) -> Response {
    let cookie = state.auth.clear_session_cookie();
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        headers.insert(header::SET_COOKIE, val);
    }
    (StatusCode::OK, headers, Json(json!({ "ok": true }))).into_response()
}

async fn api_events(
    State(state): State<AppState>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let rx = state.events_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(log) => {
            let data = serde_json::to_string(&log).ok()?;
            Some(Ok(Event::default().event("traffic").data(data)))
        }
        Err(_) => None,
    });

    Sse::new(stream).keep_alive(KeepAlive::new().interval(state.sse_keepalive).text("ping"))
}

#[derive(Deserialize)]
struct LogsQuery {
    decision: Option<String>,
    source: Option<String>,
    search: Option<String>,
    limit: Option<usize>,
    before_id: Option<i64>,
}

async fn api_logs(State(state): State<AppState>, Query(query): Query<LogsQuery>) -> Response {
    let filter = LogFilter {
        decision: query.decision,
        source: query.source,
        search: query.search,
        limit: query.limit.unwrap_or(100),
        before_id: query.before_id,
    };

    match state.db.query_logs(filter).await {
        Ok(page) => Json(page).into_response(),
        Err(e) => db_err_response(e),
    }
}

async fn api_stats(State(state): State<AppState>) -> Response {
    let audit_mode = state.audit_mode.load(Ordering::Acquire);
    let default_action = if state.default_allow.load(Ordering::Acquire) {
        "allow"
    } else {
        "deny"
    };
    let auto_record_domains = state.auto_record_domains.load(Ordering::Acquire);
    match state.db.get_stats().await {
        Ok(stats) => Json(json!({
            "total_allowed": stats.total_allowed,
            "total_denied": stats.total_denied,
            "total_would_deny": stats.total_would_deny,
            "active_rules": stats.active_rules,
            "total_rules": stats.total_rules,
            "distinct_sources": stats.distinct_sources,
            "audit_mode": audit_mode,
            "default_action": default_action,
            "auto_record_domains": auto_record_domains,
        }))
        .into_response(),
        Err(e) => db_err_response(e),
    }
}

fn settings_json(state: &AppState) -> serde_json::Value {
    json!({
        "audit_mode": state.audit_mode.load(Ordering::Acquire),
        "default_action": if state.default_allow.load(Ordering::Acquire) { "allow" } else { "deny" },
        "auto_record_domains": state.auto_record_domains.load(Ordering::Acquire),
        "metrics_public": state.metrics_public,
        "allowed_http_ports": state.allowed_http_ports,
        "allowed_connect_ports": state.allowed_connect_ports,
        "max_concurrent_connections": state.max_concurrent_connections,
        "proxy_header_timeout_secs": state.header_timeout.map(|d| d.as_secs()).unwrap_or(0),
        "proxy_tunnel_idle_timeout_secs": state.tunnel_idle_timeout.map(|d| d.as_secs()).unwrap_or(0),
        "proxy_shutdown_drain_secs": state.shutdown_drain_timeout.as_secs(),
        "sse_keepalive_secs": state.sse_keepalive.as_secs(),
    })
}

async fn api_settings_get(State(state): State<AppState>) -> Response {
    Json(settings_json(&state)).into_response()
}

#[derive(Deserialize)]
struct UpdateSettingsRequest {
    audit_mode: Option<bool>,
    default_action: Option<String>,
    auto_record_domains: Option<bool>,
}

async fn api_settings_update(
    State(state): State<AppState>,
    Json(payload): Json<UpdateSettingsRequest>,
) -> Response {
    if let Some(ref action) = payload.default_action {
        let allow = match action.trim().to_ascii_lowercase().as_str() {
            "allow" => true,
            "deny" => false,
            _ => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "default_action must be 'allow' or 'deny'" })),
                )
                    .into_response();
            }
        };
        state.default_allow.store(allow, Ordering::Release);
        let val = if allow { "allow" } else { "deny" };
        let _ = state
            .db
            .set_setting("default_action".to_string(), val.to_string())
            .await;
        info!(default_action = val, "default action updated via admin API");
    }

    if let Some(enabled) = payload.auto_record_domains {
        state.auto_record_domains.store(enabled, Ordering::Release);
        let _ = state
            .db
            .set_setting("auto_record_domains".to_string(), enabled.to_string())
            .await;
        info!(
            auto_record_domains = enabled,
            "auto_record_domains updated via admin API"
        );
    }

    if let Some(enabled) = payload.audit_mode {
        state.audit_mode.store(enabled, Ordering::Release);
        let _ = state
            .db
            .set_setting("audit_mode".to_string(), enabled.to_string())
            .await;
        info!(audit_mode = enabled, "audit mode updated via admin API");
    }

    Json(settings_json(&state)).into_response()
}

#[derive(Deserialize)]
struct ExportLogsQuery {
    format: Option<String>,
    decision: Option<String>,
    source: Option<String>,
    search: Option<String>,
}

async fn api_logs_export(
    State(state): State<AppState>,
    Query(query): Query<ExportLogsQuery>,
) -> Response {
    let filter = LogFilter {
        decision: query.decision,
        source: query.source,
        search: query.search,
        limit: 50_000,
        before_id: None,
    };

    let format = query
        .format
        .as_deref()
        .unwrap_or("csv")
        .trim()
        .to_ascii_lowercase();

    match state.db.export_logs(filter, 50_000).await {
        Ok(rows) if format == "json" => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"egress-guard-logs.json\"",
                ),
            ],
            serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".to_string()),
        )
            .into_response(),
        Ok(rows) => {
            let mut csv = String::from(
                "id,timestamp,source_ip,source_name,method,target_host,target_port,decision,reason,status_code,bytes_sent,bytes_received,duration_ms\n",
            );
            for r in rows {
                let status = r.status_code.map(|c| c.to_string()).unwrap_or_default();
                let _ = writeln!(
                    csv,
                    "{},{},{},{},{},{},{},{},{},{},{},{},{}",
                    r.id,
                    csv_escape(&r.timestamp),
                    csv_escape(&r.source_ip),
                    csv_escape(&r.source_name),
                    csv_escape(&r.method),
                    csv_escape(&r.target_host),
                    r.target_port,
                    csv_escape(&r.decision),
                    csv_escape(&r.reason),
                    status,
                    r.bytes_sent,
                    r.bytes_received,
                    r.duration_ms
                );
            }
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"egress-guard-logs.csv\"",
                    ),
                ],
                csv,
            )
                .into_response()
        }
        Err(e) => db_err_response(e),
    }
}

async fn api_logs_clear(State(state): State<AppState>) -> Response {
    match state.db.clear_logs().await {
        Ok(deleted) => {
            info!(deleted, "traffic logs cleared via admin API");
            Json(json!({ "deleted": deleted })).into_response()
        }
        Err(e) => db_err_response(e),
    }
}

async fn api_metrics(State(state): State<AppState>) -> Response {
    let db_ok = state.db.health_check().await.is_ok();
    let proxy_ok = state.proxy_ready.load(Ordering::Acquire);
    let up = if db_ok && proxy_ok { 1 } else { 0 };
    let audit = if state.audit_mode.load(Ordering::Acquire) {
        1
    } else {
        0
    };
    let active_conns = state.active_connections.load(Ordering::Relaxed);
    let active_tunnels = state.active_tunnels.load(Ordering::Relaxed);
    let active_rules = state.allowlist.active_count();

    let mut out = String::new();
    let _ = writeln!(
        out,
        "# HELP egress_guard_up Whether egress-guard DB and proxy listener are healthy."
    );
    let _ = writeln!(out, "# TYPE egress_guard_up gauge");
    let _ = writeln!(out, "egress_guard_up {up}");
    let _ = writeln!(
        out,
        "# HELP egress_guard_audit_mode Whether audit (dry-run) mode is enabled."
    );
    let _ = writeln!(out, "# TYPE egress_guard_audit_mode gauge");
    let _ = writeln!(out, "egress_guard_audit_mode {audit}");
    let _ = writeln!(
        out,
        "# HELP egress_guard_active_connections Currently open client proxy connections."
    );
    let _ = writeln!(out, "# TYPE egress_guard_active_connections gauge");
    let _ = writeln!(out, "egress_guard_active_connections {active_conns}");
    let _ = writeln!(
        out,
        "# HELP egress_guard_active_tunnels Currently active CONNECT tunnels."
    );
    let _ = writeln!(out, "# TYPE egress_guard_active_tunnels gauge");
    let _ = writeln!(out, "egress_guard_active_tunnels {active_tunnels}");
    let _ = writeln!(
        out,
        "# HELP egress_guard_allowlist_rules_active Number of enabled allowlist rules."
    );
    let _ = writeln!(out, "# TYPE egress_guard_allowlist_rules_active gauge");
    let _ = writeln!(out, "egress_guard_allowlist_rules_active {active_rules}");

    if let Ok(snap) = state.db.metrics_snapshot().await {
        let _ = writeln!(
            out,
            "# HELP egress_guard_requests_total Logged proxy requests grouped by decision and reason."
        );
        let _ = writeln!(out, "# TYPE egress_guard_requests_total counter");
        for row in snap.requests {
            let _ = writeln!(
                out,
                "egress_guard_requests_total{{decision=\"{}\",reason=\"{}\"}} {}",
                prom_escape_label(&row.decision),
                prom_escape_label(&row.reason),
                row.count
            );
        }
        let _ = writeln!(
            out,
            "# HELP egress_guard_bytes_sent_total Total bytes sent to upstreams across retained logs."
        );
        let _ = writeln!(out, "# TYPE egress_guard_bytes_sent_total counter");
        let _ = writeln!(
            out,
            "egress_guard_bytes_sent_total {}",
            snap.total_bytes_sent
        );
        let _ = writeln!(
            out,
            "# HELP egress_guard_bytes_received_total Total bytes received from upstreams across retained logs."
        );
        let _ = writeln!(out, "# TYPE egress_guard_bytes_received_total counter");
        let _ = writeln!(
            out,
            "egress_guard_bytes_received_total {}",
            snap.total_bytes_received
        );
    }

    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        out,
    )
        .into_response()
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

fn prom_escape_label(val: &str) -> String {
    val.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

async fn api_allowlist_list(State(state): State<AppState>) -> Response {
    match state.db.list_allowlist().await {
        Ok(rules) => Json(rules).into_response(),
        Err(e) => db_err_response(e),
    }
}

#[derive(Deserialize)]
struct CreateAllowlistRequest {
    pattern: String,
    #[serde(default)]
    client: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    action: String,
    #[serde(default)]
    note: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    upsert: bool,
}

fn default_true() -> bool {
    true
}

async fn api_allowlist_create(
    State(state): State<AppState>,
    Json(payload): Json<CreateAllowlistRequest>,
) -> Response {
    let pattern = match normalize_and_validate_pattern(&payload.pattern) {
        Ok(p) => p,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    };
    let raw_client = payload
        .client
        .as_deref()
        .or(payload.scope.as_deref())
        .unwrap_or("*");
    let client = match normalize_client(raw_client) {
        Ok(c) => c,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    };
    let action = match RuleAction::parse(&payload.action) {
        Ok(a) => a,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    };

    let res = if payload.upsert {
        state
            .db
            .upsert_allowlist(
                pattern,
                client,
                action,
                payload.note.trim().to_string(),
                payload.enabled,
            )
            .await
    } else {
        state
            .db
            .insert_rule(
                pattern,
                client,
                action,
                payload.note.trim().to_string(),
                payload.enabled,
            )
            .await
    };

    match res {
        Ok(rule) => {
            let _ = state.reload_allowlist().await;
            let status = if payload.upsert {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            (status, Json(rule)).into_response()
        }
        Err(e) => db_err_response(e),
    }
}

#[derive(Deserialize)]
struct UpdateAllowlistRequest {
    pattern: Option<String>,
    client: Option<String>,
    scope: Option<String>,
    action: Option<String>,
    note: Option<String>,
    enabled: Option<bool>,
}

async fn api_allowlist_update(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(payload): Json<UpdateAllowlistRequest>,
) -> Response {
    let pattern = match payload.pattern {
        Some(raw) => match normalize_and_validate_pattern(&raw) {
            Ok(p) => Some(p),
            Err(msg) => {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
            }
        },
        None => None,
    };

    let client = match payload.client.or(payload.scope) {
        Some(raw) => match normalize_client(&raw) {
            Ok(c) => Some(c),
            Err(msg) => {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
            }
        },
        None => None,
    };

    let action = match payload.action {
        Some(raw) => match RuleAction::parse(&raw) {
            Ok(a) => Some(a),
            Err(msg) => {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
            }
        },
        None => None,
    };

    let note = payload.note.map(|n| n.trim().to_string());

    match state
        .db
        .update_allowlist(id, pattern, client, action, note, payload.enabled)
        .await
    {
        Ok(rule) => {
            let _ = state.reload_allowlist().await;
            Json(rule).into_response()
        }
        Err(e) => db_err_response(e),
    }
}

async fn api_allowlist_delete(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    match state.db.delete_allowlist(id).await {
        Ok(()) => {
            let _ = state.reload_allowlist().await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => db_err_response(e),
    }
}

#[derive(Deserialize)]
struct ImportJson {
    text: String,
}

async fn api_allowlist_import(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let raw_text = if content_type.contains("application/json") {
        match serde_json::from_slice::<ImportJson>(&body) {
            Ok(parsed) => parsed.text,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("invalid json: {e}") })),
                )
                    .into_response();
            }
        }
    } else {
        match std::str::from_utf8(&body) {
            Ok(s) => s.to_string(),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "body must be valid UTF-8" })),
                )
                    .into_response();
            }
        }
    };

    let (entries, errors) = parse_plaintext_allowlist(&raw_text);
    match state.db.import_allowlist(entries).await {
        Ok(summary) => {
            let _ = state.reload_allowlist().await;
            Json(json!({
                "inserted": summary.inserted,
                "skipped": summary.skipped,
                "errors": errors,
            }))
            .into_response()
        }
        Err(e) => db_err_response(e),
    }
}

async fn api_allowlist_export(State(state): State<AppState>) -> Response {
    match state.db.list_allowlist().await {
        Ok(rules) => {
            let text = format_plaintext_allowlist(&rules);
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"egress-guard-allowlist.txt\"",
                    ),
                ],
                text,
            )
                .into_response()
        }
        Err(e) => db_err_response(e),
    }
}

async fn api_sources_list(State(state): State<AppState>) -> Response {
    match state.db.list_source_labels().await {
        Ok(labels) => Json(labels).into_response(),
        Err(e) => db_err_response(e),
    }
}

#[derive(Deserialize)]
struct CreateSourceRequest {
    cidr: String,
    label: String,
    #[serde(default)]
    note: String,
}

async fn api_sources_create(
    State(state): State<AppState>,
    Json(payload): Json<CreateSourceRequest>,
) -> Response {
    let net = match parse_cidr_or_ip(&payload.cidr) {
        Ok(n) => n,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    };

    let label = payload.label.trim().to_string();
    if label.is_empty() || label.len() > 128 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "label must be 1..=128 characters" })),
        )
            .into_response();
    }

    match state
        .db
        .insert_source_label(net.to_string(), label, payload.note.trim().to_string())
        .await
    {
        Ok(row) => {
            let _ = state.reload_sources().await;
            (StatusCode::CREATED, Json(row)).into_response()
        }
        Err(e) => db_err_response(e),
    }
}

async fn api_sources_delete(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    match state.db.delete_source_label(id).await {
        Ok(()) => {
            let _ = state.reload_sources().await;
            StatusCode::NO_CONTENT.into_response()
        }
        Err(e) => db_err_response(e),
    }
}

fn db_err_response(err: DbError) -> Response {
    let status = match err {
        DbError::NotFound => StatusCode::NOT_FOUND,
        DbError::Conflict(_) => StatusCode::CONFLICT,
        DbError::Sqlite(_) | DbError::Closed => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": err.to_string() }))).into_response()
}

async fn serve_index() -> Response {
    serve_asset("index.html", "text/html; charset=utf-8")
}

async fn serve_login() -> Response {
    serve_asset("login.html", "text/html; charset=utf-8")
}

async fn serve_style_css() -> Response {
    serve_asset("style.css", "text/css; charset=utf-8")
}

async fn serve_app_js() -> Response {
    serve_asset("app.js", "application/javascript; charset=utf-8")
}

fn serve_asset(path: &str, content_type: &'static str) -> Response {
    match UiAssets::get(path) {
        Some(file) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, content_type),
                (header::CACHE_CONTROL, "no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            file.data.into_owned(),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_peer_cidr_check_allows_matching_and_loopback() {
        let allowed_empty: Vec<IpNet> = vec![];
        assert!(is_admin_peer_allowed(
            "172.20.0.10".parse().unwrap(),
            &allowed_empty
        ));

        let cidrs: Vec<IpNet> = vec![
            "172.30.0.0/24".parse().unwrap(),
            "fd00:abcd::/64".parse().unwrap(),
        ];

        // Loopback always allowed (IPv4, IPv4-mapped IPv6, IPv6)
        assert!(is_admin_peer_allowed("127.0.0.1".parse().unwrap(), &cidrs));
        assert!(is_admin_peer_allowed("127.0.1.5".parse().unwrap(), &cidrs));
        assert!(is_admin_peer_allowed("::1".parse().unwrap(), &cidrs));
        assert!(is_admin_peer_allowed(
            "::ffff:127.0.0.1".parse().unwrap(),
            &cidrs
        ));

        // Matching CIDRs allowed (including IPv4-mapped IPv6)
        assert!(is_admin_peer_allowed("172.30.0.5".parse().unwrap(), &cidrs));
        assert!(is_admin_peer_allowed(
            "::ffff:172.30.0.5".parse().unwrap(),
            &cidrs
        ));
        assert!(is_admin_peer_allowed(
            "fd00:abcd::42".parse().unwrap(),
            &cidrs
        ));

        // Non-matching peers rejected
        assert!(!is_admin_peer_allowed(
            "172.20.0.10".parse().unwrap(),
            &cidrs
        ));
        assert!(!is_admin_peer_allowed(
            "::ffff:172.20.0.10".parse().unwrap(),
            &cidrs
        ));
        assert!(!is_admin_peer_allowed(
            "fd00:9999::1".parse().unwrap(),
            &cidrs
        ));
    }
}
