use crate::allowlist::{
    format_plaintext_allowlist, normalize_and_validate_pattern, normalize_scope,
    parse_plaintext_allowlist, AllowlistStore,
};
use crate::auth::{auth_middleware, AuthConfig};
use crate::db::{Database, DbError, LogFilter, TrafficLog};
use crate::source::{parse_cidr_or_ip, SourceResolver};
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use rust_embed::RustEmbed;
use serde::Deserialize;
use serde_json::json;
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;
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

pub fn build_router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/", get(serve_index))
        .route("/app.js", get(serve_app_js))
        .route("/api/events", get(api_events))
        .route("/api/logs", get(api_logs))
        .route("/api/stats", get(api_stats))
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
        .route("/api/sources/{id}", delete(api_sources_delete))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    Router::new()
        .route("/api/health", get(api_health))
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/login", post(api_auth_login))
        .route("/api/auth/logout", post(api_auth_logout))
        .route("/login", get(serve_login))
        .route("/style.css", get(serve_style_css))
        .merge(protected)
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
    let res = axum::serve(listener, app)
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

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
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
    match state.db.get_stats().await {
        Ok(stats) => Json(stats).into_response(),
        Err(e) => db_err_response(e),
    }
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
    scope: String,
    #[serde(default)]
    note: String,
    #[serde(default = "default_true")]
    enabled: bool,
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
    let scope = match normalize_scope(&payload.scope) {
        Ok(s) => s,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    };

    match state
        .db
        .insert_allowlist(
            pattern,
            scope,
            payload.note.trim().to_string(),
            payload.enabled,
        )
        .await
    {
        Ok(rule) => {
            let _ = state.reload_allowlist().await;
            (StatusCode::CREATED, Json(rule)).into_response()
        }
        Err(e) => db_err_response(e),
    }
}

#[derive(Deserialize)]
struct UpdateAllowlistRequest {
    pattern: Option<String>,
    scope: Option<String>,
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

    let scope = match payload.scope {
        Some(raw) => match normalize_scope(&raw) {
            Ok(s) => Some(s),
            Err(msg) => {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
            }
        },
        None => None,
    };

    let note = payload.note.map(|n| n.trim().to_string());

    match state
        .db
        .update_allowlist(id, pattern, scope, note, payload.enabled)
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
