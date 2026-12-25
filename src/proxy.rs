use crate::allowlist::{
    normalize_and_validate_pattern, normalize_host, AllowlistStore, PolicyOutcome,
};
use crate::db::{Database, NewTrafficLog, TrafficLog};
use crate::source::SourceResolver;
use crate::ssrf::{resolve_and_dial, DialError, DnsResolver, ProxyPolicy};
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{HeaderName, HeaderValue, HOST};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

pub type ProxyBody = BoxBody<Bytes, hyper::Error>;

#[derive(Clone)]
pub struct ProxyContext {
    pub allowlist: AllowlistStore,
    pub sources: SourceResolver,
    pub db: Database,
    pub events_tx: broadcast::Sender<TrafficLog>,
    pub policy: ProxyPolicy,
    pub resolver: Arc<dyn DnsResolver>,
    pub ready: Arc<AtomicBool>,
    pub audit_mode: Arc<AtomicBool>,
    pub default_allow: Arc<AtomicBool>,
    pub auto_record_domains: Arc<AtomicBool>,
    pub active_connections: Arc<AtomicU64>,
    pub active_tunnels: Arc<AtomicU64>,
    pub max_concurrent_connections: usize,
    pub header_timeout: Option<Duration>,
    pub tunnel_idle_timeout: Option<Duration>,
    pub shutdown_drain_timeout: Duration,
}

struct ActiveGaugeGuard(Arc<AtomicU64>);

impl ActiveGaugeGuard {
    fn acquire(counter: Arc<AtomicU64>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveGaugeGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Runs the HTTP/HTTPS forward proxy accept loop until `shutdown` fires.
pub async fn serve_proxy(
    listener: TcpListener,
    ctx: ProxyContext,
    mut shutdown: watch::Receiver<bool>,
) {
    ctx.ready.store(true, Ordering::Release);
    if let Ok(local) = listener.local_addr() {
        info!(addr = %local, "forward proxy listening");
    }

    let conn_limit = Arc::new(Semaphore::new(ctx.max_concurrent_connections.max(1)));
    let mut tasks = JoinSet::new();

    loop {
        let permit = tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("forward proxy shutting down, draining active connections");
                    break;
                }
                continue;
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
            p = conn_limit.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break,
            }
        };

        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    info!("forward proxy shutting down, draining active connections");
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, peer_addr)) => {
                        let _ = stream.set_nodelay(true);
                        let conn_ctx = ctx.clone();
                        let conn_shutdown = shutdown.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            handle_client_connection(stream, peer_addr, conn_ctx, conn_shutdown).await;
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "proxy accept error");
                    }
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }

    ctx.ready.store(false, Ordering::Release);

    let drain = tokio::time::timeout(ctx.shutdown_drain_timeout, async {
        while tasks.join_next().await.is_some() {}
    });
    if drain.await.is_err() {
        tasks.abort_all();
    }
    info!("forward proxy stopped");
}

async fn handle_client_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    ctx: ProxyContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let _conn_guard = ActiveGaugeGuard::acquire(ctx.active_connections.clone());
    let io = TokioIo::new(stream);
    let header_timeout = ctx.header_timeout;
    let drain_timeout = ctx.shutdown_drain_timeout.min(Duration::from_secs(2));
    let req_shutdown = shutdown.clone();
    let service = service_fn(move |req| {
        let ctx = ctx.clone();
        let req_shutdown = req_shutdown.clone();
        async move { handle_request(req, peer_addr, ctx, req_shutdown).await }
    });

    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .preserve_header_case(true)
        .title_case_headers(true)
        .timer(TokioTimer::new());
    if let Some(timeout) = header_timeout {
        builder.header_read_timeout(timeout);
    }

    let conn = builder.serve_connection(io, service).with_upgrades();

    tokio::pin!(conn);

    tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                debug!(peer = %peer_addr, error = %e, "proxy client connection closed with error");
            }
        }
        _ = shutdown.changed() => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(drain_timeout, conn).await;
        }
    }
}

async fn handle_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    ctx: ProxyContext,
    shutdown: watch::Receiver<bool>,
) -> Result<Response<ProxyBody>, hyper::Error> {
    if req.method() == Method::CONNECT {
        Ok(handle_connect(req, peer_addr, ctx, shutdown).await)
    } else {
        Ok(handle_http(req, peer_addr, ctx).await)
    }
}

async fn handle_connect(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    ctx: ProxyContext,
    mut shutdown: watch::Receiver<bool>,
) -> Response<ProxyBody> {
    let start = Instant::now();
    let client_ip = crate::ssrf::normalize_ip(peer_addr.ip());
    let source_name = ctx.sources.resolve(client_ip).await;

    let authority = match req.uri().authority() {
        Some(auth) => auth,
        None => {
            emit_log(
                &ctx,
                NewTrafficLog {
                    source_ip: client_ip.to_string(),
                    source_name,
                    method: "CONNECT".to_string(),
                    target_host: req.uri().to_string(),
                    target_port: 0,
                    decision: "DENIED".to_string(),
                    reason: "invalid_target".to_string(),
                    status_code: Some(StatusCode::BAD_REQUEST.as_u16()),
                    bytes_sent: 0,
                    bytes_received: 0,
                    duration_ms: start.elapsed().as_millis() as u64,
                },
            )
            .await;
            return text_response(StatusCode::BAD_REQUEST, "invalid CONNECT target\n");
        }
    };

    let host = normalize_host(authority.host());
    let port = match authority.port_u16() {
        Some(p) => p,
        None => {
            emit_log(
                &ctx,
                NewTrafficLog {
                    source_ip: client_ip.to_string(),
                    source_name,
                    method: "CONNECT".to_string(),
                    target_host: host,
                    target_port: 0,
                    decision: "DENIED".to_string(),
                    reason: "invalid_target".to_string(),
                    status_code: Some(StatusCode::BAD_REQUEST.as_u16()),
                    bytes_sent: 0,
                    bytes_received: 0,
                    duration_ms: start.elapsed().as_millis() as u64,
                },
            )
            .await;
            return text_response(StatusCode::BAD_REQUEST, "CONNECT requires host:port\n");
        }
    };

    if !ctx.policy.is_connect_port_allowed(port) {
        emit_log(
            &ctx,
            NewTrafficLog {
                source_ip: client_ip.to_string(),
                source_name,
                method: "CONNECT".to_string(),
                target_host: host,
                target_port: port,
                decision: "DENIED".to_string(),
                reason: "port_denied".to_string(),
                status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                bytes_sent: 0,
                bytes_received: 0,
                duration_ms: start.elapsed().as_millis() as u64,
            },
        )
        .await;
        return text_response(StatusCode::FORBIDDEN, "port_denied\n");
    }

    let default_allow = ctx.default_allow.load(Ordering::Acquire);
    let outcome = ctx
        .allowlist
        .evaluate(&host, client_ip, &source_name, default_allow);
    let (decision, reason) = match outcome {
        PolicyOutcome::AllowRule => ("ALLOWED", outcome.reason()),
        PolicyOutcome::AllowDefault => ("ALLOWED", outcome.reason()),
        PolicyOutcome::DenyRule => {
            emit_log(
                &ctx,
                NewTrafficLog {
                    source_ip: client_ip.to_string(),
                    source_name,
                    method: "CONNECT".to_string(),
                    target_host: host,
                    target_port: port,
                    decision: "DENIED".to_string(),
                    reason: outcome.reason().to_string(),
                    status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                    bytes_sent: 0,
                    bytes_received: 0,
                    duration_ms: start.elapsed().as_millis() as u64,
                },
            )
            .await;
            return text_response(StatusCode::FORBIDDEN, "blocked_by_rule\n");
        }
        PolicyOutcome::DenyDefault => {
            if ctx.audit_mode.load(Ordering::Acquire) {
                ("WOULD_DENY", "audit_not_in_allowlist")
            } else {
                emit_log(
                    &ctx,
                    NewTrafficLog {
                        source_ip: client_ip.to_string(),
                        source_name,
                        method: "CONNECT".to_string(),
                        target_host: host,
                        target_port: port,
                        decision: "DENIED".to_string(),
                        reason: outcome.reason().to_string(),
                        status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                        bytes_sent: 0,
                        bytes_received: 0,
                        duration_ms: start.elapsed().as_millis() as u64,
                    },
                )
                .await;
                return text_response(StatusCode::FORBIDDEN, "not_in_allowlist\n");
            }
        }
    };

    let (upstream, _addr) =
        match resolve_and_dial(&host, port, &ctx.policy, ctx.resolver.as_ref()).await {
            Ok(res) => res,
            Err(err) => {
                let (status, reason) = map_dial_error(&err);
                emit_log(
                    &ctx,
                    NewTrafficLog {
                        source_ip: client_ip.to_string(),
                        source_name,
                        method: "CONNECT".to_string(),
                        target_host: host,
                        target_port: port,
                        decision: "DENIED".to_string(),
                        reason: reason.to_string(),
                        status_code: Some(status.as_u16()),
                        bytes_sent: 0,
                        bytes_received: 0,
                        duration_ms: start.elapsed().as_millis() as u64,
                    },
                )
                .await;
                return text_response(status, &format!("{reason}\n"));
            }
        };

    if outcome == PolicyOutcome::AllowDefault && ctx.auto_record_domains.load(Ordering::Acquire) {
        maybe_record_discovered_domain(&ctx, &host, &source_name);
    }

    let log_id = emit_log(
        &ctx,
        NewTrafficLog {
            source_ip: client_ip.to_string(),
            source_name,
            method: "CONNECT".to_string(),
            target_host: host.clone(),
            target_port: port,
            decision: decision.to_string(),
            reason: reason.to_string(),
            status_code: Some(StatusCode::OK.as_u16()),
            bytes_sent: 0,
            bytes_received: 0,
            duration_ms: start.elapsed().as_millis() as u64,
        },
    )
    .await;

    // Must obtain the upgrade future BEFORE returning 200 OK to avoid deadlock.
    let upgrade_fut = hyper::upgrade::on(req);
    let ctx_clone = ctx.clone();

    tokio::spawn(async move {
        let _tunnel_guard = ActiveGaugeGuard::acquire(ctx_clone.active_tunnels.clone());
        let bytes_sent = Arc::new(AtomicU64::new(0));
        let bytes_received = Arc::new(AtomicU64::new(0));
        let mut counting_upstream =
            CountingStream::new(upstream, bytes_sent.clone(), bytes_received.clone());

        match upgrade_fut.await {
            Ok(upgraded) => {
                let mut client_io = TokioIo::new(upgraded);
                let idle_timeout = ctx_clone.tunnel_idle_timeout;
                let tx_watch = bytes_sent.clone();
                let rx_watch = bytes_received.clone();

                tokio::select! {
                    res = tokio::io::copy_bidirectional(&mut client_io, &mut counting_upstream) => {
                        if let Err(e) = res {
                            debug!(target = %host, error = %e, "CONNECT tunnel closed");
                        }
                    }
                    _ = idle_watchdog(tx_watch, rx_watch, idle_timeout), if idle_timeout.is_some() => {
                        debug!(target = %host, "CONNECT tunnel closed due to idle timeout");
                    }
                    _ = shutdown.changed() => {
                        debug!(target = %host, "CONNECT tunnel closing on shutdown");
                    }
                }

                let sent = bytes_sent.load(Ordering::Relaxed);
                let received = bytes_received.load(Ordering::Relaxed);
                let duration_ms = start.elapsed().as_millis() as u64;
                if let Some(id) = log_id {
                    if let Ok(Some(updated)) = ctx_clone
                        .db
                        .update_log_metrics(id, sent, received, duration_ms)
                        .await
                    {
                        let _ = ctx_clone.events_tx.send(updated);
                    }
                }
            }
            Err(e) => {
                debug!(target = %host, error = %e, "CONNECT upgrade failed");
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(empty_body())
        .unwrap_or_else(|_| text_response(StatusCode::OK, ""))
}

async fn handle_http(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    ctx: ProxyContext,
) -> Response<ProxyBody> {
    let start = Instant::now();
    let client_ip = crate::ssrf::normalize_ip(peer_addr.ip());
    let source_name = ctx.sources.resolve(client_ip).await;
    let method_str = req.method().to_string();

    if let Some(scheme) = req.uri().scheme_str() {
        if !scheme.eq_ignore_ascii_case("http") {
            emit_log(
                &ctx,
                NewTrafficLog {
                    source_ip: client_ip.to_string(),
                    source_name,
                    method: method_str,
                    target_host: req.uri().host().unwrap_or("").to_string(),
                    target_port: req.uri().port_u16().unwrap_or(0),
                    decision: "DENIED".to_string(),
                    reason: "unsupported_scheme".to_string(),
                    status_code: Some(StatusCode::BAD_REQUEST.as_u16()),
                    bytes_sent: 0,
                    bytes_received: 0,
                    duration_ms: start.elapsed().as_millis() as u64,
                },
            )
            .await;
            return text_response(StatusCode::BAD_REQUEST, "only http:// is supported\n");
        }
    }

    let (host, port) = match extract_http_target(&req) {
        Some(target) => target,
        None => {
            emit_log(
                &ctx,
                NewTrafficLog {
                    source_ip: client_ip.to_string(),
                    source_name,
                    method: method_str,
                    target_host: req.uri().to_string(),
                    target_port: 0,
                    decision: "DENIED".to_string(),
                    reason: "invalid_target".to_string(),
                    status_code: Some(StatusCode::BAD_REQUEST.as_u16()),
                    bytes_sent: 0,
                    bytes_received: 0,
                    duration_ms: start.elapsed().as_millis() as u64,
                },
            )
            .await;
            return text_response(StatusCode::BAD_REQUEST, "missing target host\n");
        }
    };

    if !ctx.policy.is_http_port_allowed(port) {
        emit_log(
            &ctx,
            NewTrafficLog {
                source_ip: client_ip.to_string(),
                source_name,
                method: method_str,
                target_host: host,
                target_port: port,
                decision: "DENIED".to_string(),
                reason: "port_denied".to_string(),
                status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                bytes_sent: 0,
                bytes_received: 0,
                duration_ms: start.elapsed().as_millis() as u64,
            },
        )
        .await;
        return text_response(StatusCode::FORBIDDEN, "port_denied\n");
    }

    let default_allow = ctx.default_allow.load(Ordering::Acquire);
    let outcome = ctx
        .allowlist
        .evaluate(&host, client_ip, &source_name, default_allow);
    let (decision, reason) = match outcome {
        PolicyOutcome::AllowRule => ("ALLOWED", outcome.reason()),
        PolicyOutcome::AllowDefault => ("ALLOWED", outcome.reason()),
        PolicyOutcome::DenyRule => {
            emit_log(
                &ctx,
                NewTrafficLog {
                    source_ip: client_ip.to_string(),
                    source_name,
                    method: method_str,
                    target_host: host,
                    target_port: port,
                    decision: "DENIED".to_string(),
                    reason: outcome.reason().to_string(),
                    status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                    bytes_sent: 0,
                    bytes_received: 0,
                    duration_ms: start.elapsed().as_millis() as u64,
                },
            )
            .await;
            return text_response(StatusCode::FORBIDDEN, "blocked_by_rule\n");
        }
        PolicyOutcome::DenyDefault => {
            if ctx.audit_mode.load(Ordering::Acquire) {
                ("WOULD_DENY", "audit_not_in_allowlist")
            } else {
                emit_log(
                    &ctx,
                    NewTrafficLog {
                        source_ip: client_ip.to_string(),
                        source_name,
                        method: method_str,
                        target_host: host,
                        target_port: port,
                        decision: "DENIED".to_string(),
                        reason: outcome.reason().to_string(),
                        status_code: Some(StatusCode::FORBIDDEN.as_u16()),
                        bytes_sent: 0,
                        bytes_received: 0,
                        duration_ms: start.elapsed().as_millis() as u64,
                    },
                )
                .await;
                return text_response(StatusCode::FORBIDDEN, "not_in_allowlist\n");
            }
        }
    };

    let (upstream, _addr) =
        match resolve_and_dial(&host, port, &ctx.policy, ctx.resolver.as_ref()).await {
            Ok(res) => res,
            Err(err) => {
                let (status, reason) = map_dial_error(&err);
                emit_log(
                    &ctx,
                    NewTrafficLog {
                        source_ip: client_ip.to_string(),
                        source_name,
                        method: method_str,
                        target_host: host,
                        target_port: port,
                        decision: "DENIED".to_string(),
                        reason: reason.to_string(),
                        status_code: Some(status.as_u16()),
                        bytes_sent: 0,
                        bytes_received: 0,
                        duration_ms: start.elapsed().as_millis() as u64,
                    },
                )
                .await;
                return text_response(status, &format!("{reason}\n"));
            }
        };

    if outcome == PolicyOutcome::AllowDefault && ctx.auto_record_domains.load(Ordering::Acquire) {
        maybe_record_discovered_domain(&ctx, &host, &source_name);
    }

    let bytes_sent = Arc::new(AtomicU64::new(0));
    let bytes_received = Arc::new(AtomicU64::new(0));
    let counting = CountingStream::new(upstream, bytes_sent.clone(), bytes_received.clone());

    let (mut sender, conn) =
        match hyper::client::conn::http1::handshake(TokioIo::new(counting)).await {
            Ok(pair) => pair,
            Err(e) => {
                emit_log(
                    &ctx,
                    NewTrafficLog {
                        source_ip: client_ip.to_string(),
                        source_name,
                        method: method_str,
                        target_host: host,
                        target_port: port,
                        decision: "DENIED".to_string(),
                        reason: "upstream_connect_error".to_string(),
                        status_code: Some(StatusCode::BAD_GATEWAY.as_u16()),
                        bytes_sent: 0,
                        bytes_received: 0,
                        duration_ms: start.elapsed().as_millis() as u64,
                    },
                )
                .await;
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("upstream handshake failed: {e}\n"),
                );
            }
        };

    tokio::spawn(async move {
        if let Err(e) = conn.await {
            debug!(error = %e, "upstream HTTP connection closed");
        }
    });

    let outgoing = rewrite_outgoing_request(req, &host, port);

    let resp = match sender.send_request(outgoing).await {
        Ok(r) => r,
        Err(e) => {
            emit_log(
                &ctx,
                NewTrafficLog {
                    source_ip: client_ip.to_string(),
                    source_name,
                    method: method_str,
                    target_host: host,
                    target_port: port,
                    decision: "DENIED".to_string(),
                    reason: "upstream_error".to_string(),
                    status_code: Some(StatusCode::BAD_GATEWAY.as_u16()),
                    bytes_sent: bytes_sent.load(Ordering::Relaxed),
                    bytes_received: bytes_received.load(Ordering::Relaxed),
                    duration_ms: start.elapsed().as_millis() as u64,
                },
            )
            .await;
            return text_response(
                StatusCode::BAD_GATEWAY,
                &format!("upstream request failed: {e}\n"),
            );
        }
    };

    let (mut parts, body) = resp.into_parts();
    strip_hop_by_hop_headers(&mut parts.headers);
    let status_code = parts.status.as_u16();

    let log_id = emit_log(
        &ctx,
        NewTrafficLog {
            source_ip: client_ip.to_string(),
            source_name,
            method: method_str,
            target_host: host,
            target_port: port,
            decision: decision.to_string(),
            reason: reason.to_string(),
            status_code: Some(status_code),
            bytes_sent: bytes_sent.load(Ordering::Relaxed),
            bytes_received: bytes_received.load(Ordering::Relaxed),
            duration_ms: start.elapsed().as_millis() as u64,
        },
    )
    .await;

    let tracked = TrackOnDropBody {
        inner: body,
        ctx,
        log_id,
        bytes_sent,
        bytes_received,
        start,
        finished: false,
    };

    Response::from_parts(parts, BodyExt::boxed(tracked))
}

fn rewrite_outgoing_request(req: Request<Incoming>, host: &str, port: u16) -> Request<Incoming> {
    let (mut parts, body) = req.into_parts();

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    parts.uri = path_and_query
        .parse::<Uri>()
        .unwrap_or_else(|_| Uri::from_static("/"));

    strip_hop_by_hop_headers(&mut parts.headers);
    parts.headers.remove("x-forwarded-for");
    parts.headers.remove("forwarded");
    parts.headers.remove("via");

    let host_value = if host.contains(':') {
        if port == 80 {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == 80 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };

    if let Ok(val) = HeaderValue::from_str(&host_value) {
        parts.headers.insert(HOST, val);
    }

    Request::from_parts(parts, body)
}

fn strip_hop_by_hop_headers(headers: &mut hyper::HeaderMap) {
    let mut dynamic_names: HashSet<HeaderName> = HashSet::new();
    for val in headers.get_all("connection") {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim();
                if !t.is_empty() {
                    if let Ok(name) = HeaderName::from_bytes(t.as_bytes()) {
                        dynamic_names.insert(name);
                    }
                }
            }
        }
    }

    for name in dynamic_names {
        headers.remove(name);
    }

    for static_name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        // Preserve transfer-encoding for chunked framing managed by hyper?
        // Actually hyper handles framing cleanly; keep transfer-encoding only on incoming/outgoing if needed.
        if static_name == "transfer-encoding" {
            continue;
        }
        headers.remove(static_name);
    }
}

fn extract_http_target(req: &Request<Incoming>) -> Option<(String, u16)> {
    if let Some(auth) = req.uri().authority() {
        let host = normalize_host(auth.host());
        if !host.is_empty() {
            let port = auth.port_u16().unwrap_or(80);
            return Some((host, port));
        }
    }

    let host_hdr = req.headers().get(HOST)?.to_str().ok()?.trim();
    if host_hdr.is_empty() {
        return None;
    }

    let uri: Uri = format!("http://{host_hdr}/").parse().ok()?;
    let auth = uri.authority()?;
    let host = normalize_host(auth.host());
    if host.is_empty() {
        return None;
    }
    Some((host, auth.port_u16().unwrap_or(80)))
}

fn map_dial_error(err: &DialError) -> (StatusCode, &'static str) {
    match err {
        DialError::PrivateIpBlocked(_) => (StatusCode::FORBIDDEN, "private_ip_blocked"),
        DialError::DnsFailed(_) => (StatusCode::BAD_GATEWAY, "dns_error"),
        DialError::ConnectFailed(_) => (StatusCode::BAD_GATEWAY, "upstream_connect_error"),
    }
}

async fn emit_log(ctx: &ProxyContext, entry: NewTrafficLog) -> Option<i64> {
    match ctx.db.insert_log(entry).await {
        Ok(log) => {
            let id = log.id;
            let _ = ctx.events_tx.send(log);
            Some(id)
        }
        Err(e) => {
            warn!(error = %e, "failed to persist traffic log");
            None
        }
    }
}

fn maybe_record_discovered_domain(ctx: &ProxyContext, host: &str, source_name: &str) {
    if host.parse::<IpAddr>().is_ok() {
        return;
    }
    let Ok(pattern) = normalize_and_validate_pattern(host) else {
        return;
    };
    let db = ctx.db.clone();
    let allowlist = ctx.allowlist.clone();
    let note = format!("auto-recorded from {source_name}");
    tokio::spawn(async move {
        match db.record_discovered_domain(pattern, note).await {
            Ok(true) => {
                if let Ok(rules) = db.list_allowlist().await {
                    allowlist.replace(rules);
                }
            }
            Ok(false) => {}
            Err(e) => {
                debug!(error = %e, "failed to auto-record discovered domain");
            }
        }
    });
}

fn empty_body() -> ProxyBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

fn text_response(status: StatusCode, msg: &str) -> Response<ProxyBody> {
    let body = Full::new(Bytes::from(msg.to_string()))
        .map_err(|never| match never {})
        .boxed();
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8");
    if status != StatusCode::OK {
        builder = builder.header("connection", "close");
    }
    builder.body(body).unwrap()
}

async fn idle_watchdog(
    bytes_sent: Arc<AtomicU64>,
    bytes_received: Arc<AtomicU64>,
    idle_timeout: Option<Duration>,
) {
    let Some(limit) = idle_timeout else {
        std::future::pending::<()>().await;
        return;
    };
    let tick = (limit / 2).clamp(Duration::from_millis(50), Duration::from_secs(15));
    let mut last_total =
        bytes_sent.load(Ordering::Relaxed) + bytes_received.load(Ordering::Relaxed);
    let mut last_activity = Instant::now();

    loop {
        tokio::time::sleep(tick).await;
        let current = bytes_sent.load(Ordering::Relaxed) + bytes_received.load(Ordering::Relaxed);
        if current != last_total {
            last_total = current;
            last_activity = Instant::now();
        } else if last_activity.elapsed() >= limit {
            return;
        }
    }
}

struct CountingStream<S> {
    inner: S,
    bytes_sent: Arc<AtomicU64>,
    bytes_received: Arc<AtomicU64>,
}

impl<S> CountingStream<S> {
    fn new(inner: S, bytes_sent: Arc<AtomicU64>, bytes_received: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            bytes_sent,
            bytes_received,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let read = buf.filled().len().saturating_sub(before) as u64;
            self.bytes_received.fetch_add(read, Ordering::Relaxed);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            self.bytes_sent.fetch_add(*n as u64, Ordering::Relaxed);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct TrackOnDropBody {
    inner: Incoming,
    ctx: ProxyContext,
    log_id: Option<i64>,
    bytes_sent: Arc<AtomicU64>,
    bytes_received: Arc<AtomicU64>,
    start: Instant,
    finished: bool,
}

impl TrackOnDropBody {
    fn flush_metrics(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let Some(id) = self.log_id else {
            return;
        };
        let db = self.ctx.db.clone();
        let tx = self.ctx.events_tx.clone();
        let sent = self.bytes_sent.load(Ordering::Relaxed);
        let received = self.bytes_received.load(Ordering::Relaxed);
        let duration_ms = self.start.elapsed().as_millis() as u64;
        tokio::spawn(async move {
            if let Ok(Some(updated)) = db.update_log_metrics(id, sent, received, duration_ms).await
            {
                let _ = tx.send(updated);
            }
        });
    }
}

impl Body for TrackOnDropBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let res = Pin::new(&mut self.inner).poll_frame(cx);
        if matches!(res, Poll::Ready(None) | Poll::Ready(Some(Err(_)))) {
            self.flush_metrics();
        }
        res
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for TrackOnDropBody {
    fn drop(&mut self) {
        self.flush_metrics();
    }
}
