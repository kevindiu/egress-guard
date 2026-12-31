use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use egress_guard::admin::{build_router, serve_admin};
use egress_guard::auth::AuthConfig;
use egress_guard::db::{Database, LogFilter};
use egress_guard::init_state;
use egress_guard::proxy::serve_proxy;
use egress_guard::ssrf::{DnsResolver, ProxyPolicy, ResolveFuture};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tower::ServiceExt;

struct MapResolver {
    records: HashMap<String, Vec<SocketAddr>>,
}

impl DnsResolver for MapResolver {
    fn resolve<'a>(&'a self, host: &'a str, _port: u16) -> ResolveFuture<'a> {
        let res = self.records.get(host).cloned();
        Box::pin(async move {
            res.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "host not in test resolver")
            })
        })
    }
}

async fn start_mock_http_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    req_text.len(),
                    req_text
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    addr
}

async fn start_mock_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    addr
}

async fn send_raw_http(proxy_addr: SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn http_proxy_forwards_strips_headers_and_hot_reloads() {
    let upstream = start_mock_http_server().await;
    let mut records = HashMap::new();
    records.insert("api.example.com".to_string(), vec![upstream]);

    let db = Database::open(Path::new(":memory:"), 1000).unwrap();
    let auth = AuthConfig::new(None, Some("test-secret"), false);
    let policy = ProxyPolicy::for_testing(vec![upstream.port()], vec![upstream.port()], false);
    let resolver = Arc::new(MapResolver { records });

    let (app_state, proxy_ctx) =
        init_state(db.clone(), auth, policy, resolver, Duration::from_secs(5))
            .await
            .unwrap();

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let proxy_task = tokio::spawn(serve_proxy(proxy_listener, proxy_ctx, shutdown_rx.clone()));
    let admin_task = tokio::spawn(serve_admin(admin_listener, app_state, shutdown_rx));

    // 1. Denied initially (deny-by-default)
    let req = format!(
        "GET http://api.example.com:{}/hello HTTP/1.1\r\nHost: api.example.com:{}\r\nProxy-Authorization: Basic secret\r\nProxy-Connection: keep-alive\r\nConnection: close\r\n\r\n",
        upstream.port(),
        upstream.port()
    );
    let denied_resp = send_raw_http(proxy_addr, &req).await;
    assert!(
        denied_resp.starts_with("HTTP/1.1 403"),
        "expected 403, got: {denied_resp}"
    );

    // 2. Add rule via Admin API (hot reload, zero restart)
    let mut admin_stream = TcpStream::connect(admin_addr).await.unwrap();
    let body = json!({ "pattern": ".example.com", "scope": "global", "note": "test" }).to_string();
    let add_req = format!(
        "POST /api/allowlist HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    admin_stream.write_all(add_req.as_bytes()).await.unwrap();
    let mut add_resp = String::new();
    admin_stream.read_to_string(&mut add_resp).await.unwrap();
    assert!(
        add_resp.starts_with("HTTP/1.1 201"),
        "expected 201, got: {add_resp}"
    );
    let rule_json: Value =
        serde_json::from_str(add_resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let rule_id = rule_json["id"].as_i64().unwrap();

    // 3. Same request now succeeds and strips proxy headers without adding X-Forwarded-For / Via
    let allowed_resp = send_raw_http(proxy_addr, &req).await;
    assert!(
        allowed_resp.starts_with("HTTP/1.1 200"),
        "expected 200, got: {allowed_resp}"
    );
    let echoed = allowed_resp.to_ascii_lowercase();
    assert!(
        !echoed.contains("proxy-authorization"),
        "Proxy-Authorization leaked: {allowed_resp}"
    );
    assert!(
        !echoed.contains("proxy-connection"),
        "Proxy-Connection leaked: {allowed_resp}"
    );
    assert!(
        !echoed.contains("x-forwarded-for"),
        "X-Forwarded-For must not be added: {allowed_resp}"
    );
    assert!(
        !echoed.contains("\nvia:"),
        "Via must not be added: {allowed_resp}"
    );
    assert!(
        allowed_resp.contains("GET /hello HTTP/1.1"),
        "expected origin-form path: {allowed_resp}"
    );

    // 4. Disable rule via PATCH -> immediately denied again
    let mut patch_stream = TcpStream::connect(admin_addr).await.unwrap();
    let patch_body = json!({ "enabled": false }).to_string();
    let patch_req = format!(
        "PATCH /api/allowlist/{rule_id} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        patch_body.len(),
        patch_body
    );
    patch_stream.write_all(patch_req.as_bytes()).await.unwrap();
    let mut patch_resp = String::new();
    patch_stream.read_to_string(&mut patch_resp).await.unwrap();
    assert!(patch_resp.starts_with("HTTP/1.1 200"));

    let denied_again = send_raw_http(proxy_addr, &req).await;
    assert!(denied_again.starts_with("HTTP/1.1 403"));

    let _ = shutdown_tx.send(true);
    let _ = tokio::join!(proxy_task, admin_task);
}

#[tokio::test]
async fn connect_tunnel_and_byte_counting() {
    let echo = start_mock_echo_server().await;
    let mut records = HashMap::new();
    records.insert("tunnel.example.com".to_string(), vec![echo]);

    let db = Database::open(Path::new(":memory:"), 1000).unwrap();
    db.insert_allowlist(
        "tunnel.example.com".to_string(),
        "global".to_string(),
        "echo".to_string(),
        true,
    )
    .await
    .unwrap();

    let auth = AuthConfig::new(None, Some("test-secret"), false);
    let policy = ProxyPolicy::for_testing(vec![80, 443], vec![echo.port()], false);
    let resolver = Arc::new(MapResolver { records });

    let (app_state, proxy_ctx) =
        init_state(db.clone(), auth, policy, resolver, Duration::from_secs(5))
            .await
            .unwrap();
    let _ = app_state;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(serve_proxy(listener, proxy_ctx, shutdown_rx));

    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let connect_req = format!(
        "CONNECT tunnel.example.com:{} HTTP/1.1\r\nHost: tunnel.example.com:{}\r\n\r\n",
        echo.port(),
        echo.port()
    );
    stream.write_all(connect_req.as_bytes()).await.unwrap();

    let mut hdr_buf = vec![0u8; 256];
    let n = stream.read(&mut hdr_buf).await.unwrap();
    let hdr = String::from_utf8_lossy(&hdr_buf[..n]);
    assert!(
        hdr.starts_with("HTTP/1.1 200"),
        "expected 200 OK, got: {hdr}"
    );

    let payload = b"hello-secure-tunnel";
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, payload);

    drop(stream);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let logs = db
        .query_logs(LogFilter {
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(logs.items.len(), 1);
    assert_eq!(logs.items[0].decision, "ALLOWED");
    assert_eq!(logs.items[0].bytes_sent, payload.len() as i64);
    assert_eq!(logs.items[0].bytes_received, payload.len() as i64);

    let _ = shutdown_tx.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn strict_policy_blocks_ssrf_and_disallowed_ports_even_when_allowlisted() {
    let mut records = HashMap::new();
    records.insert(
        "internal.example.com".to_string(),
        vec!["127.0.0.1:443".parse().unwrap()],
    );
    records.insert(
        "tailscale.example.com".to_string(),
        vec!["100.64.0.5:443".parse().unwrap()],
    );
    records.insert(
        "mapped.example.com".to_string(),
        vec!["[::ffff:169.254.169.254]:80".parse().unwrap()],
    );

    let db = Database::open(Path::new(":memory:"), 1000).unwrap();
    db.insert_allowlist(
        ".example.com".to_string(),
        "global".to_string(),
        "".to_string(),
        true,
    )
    .await
    .unwrap();

    let auth = AuthConfig::new(None, Some("test-secret"), false);
    let policy = ProxyPolicy::strict(Duration::from_secs(2));
    let resolver = Arc::new(MapResolver { records });

    let (_app_state, proxy_ctx) =
        init_state(db.clone(), auth, policy, resolver, Duration::from_secs(5))
            .await
            .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(serve_proxy(listener, proxy_ctx, shutdown_rx));

    // Port denied: CONNECT to port 80
    let r1 = send_raw_http(
        proxy_addr,
        "CONNECT internal.example.com:80 HTTP/1.1\r\nHost: internal.example.com:80\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r1.starts_with("HTTP/1.1 403"));
    assert!(r1.contains("port_denied"));

    // Port denied: HTTP to port 8080
    let r2 = send_raw_http(
        proxy_addr,
        "GET http://internal.example.com:8080/ HTTP/1.1\r\nHost: internal.example.com:8080\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r2.starts_with("HTTP/1.1 403"));
    assert!(r2.contains("port_denied"));

    // SSRF blocked: loopback via allowlisted domain
    let r3 = send_raw_http(
        proxy_addr,
        "CONNECT internal.example.com:443 HTTP/1.1\r\nHost: internal.example.com:443\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r3.starts_with("HTTP/1.1 403"));
    assert!(r3.contains("private_ip_blocked"));

    // SSRF blocked: Tailscale CGNAT IPv4 via allowlisted domain
    let r4 = send_raw_http(
        proxy_addr,
        "CONNECT tailscale.example.com:443 HTTP/1.1\r\nHost: tailscale.example.com:443\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r4.starts_with("HTTP/1.1 403"));
    assert!(r4.contains("private_ip_blocked"));

    // SSRF blocked: IPv4-mapped IPv6 cloud metadata
    let r5 = send_raw_http(
        proxy_addr,
        "GET http://mapped.example.com/latest/meta-data/ HTTP/1.1\r\nHost: mapped.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r5.starts_with("HTTP/1.1 403"));
    assert!(r5.contains("private_ip_blocked"));

    let _ = shutdown_tx.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn auth_middleware_enforces_signed_cookie_and_ignores_forwarded_user() {
    let db = Database::open(Path::new(":memory:"), 1000).unwrap();
    let auth = AuthConfig::new(Some("my-strong-password"), Some("fixed-key"), false);
    let policy = ProxyPolicy::strict(Duration::from_secs(2));
    let resolver = Arc::new(MapResolver {
        records: HashMap::new(),
    });

    let (app_state, _proxy_ctx) = init_state(db, auth, policy, resolver, Duration::from_secs(5))
        .await
        .unwrap();
    app_state
        .proxy_ready
        .store(true, std::sync::atomic::Ordering::Release);

    let app = build_router(app_state);

    // 1. /api/health is public
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 2. Unauthenticated API access returns 401
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/logs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 3. Spoofed X-Forwarded-User header is ignored -> still 401
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/allowlist")
                .header("x-forwarded-user", "admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 4. Wrong password -> 401
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "password": "wrong" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 5. Correct password -> 200 with HttpOnly SameSite=Lax cookie
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "password": "my-strong-password" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let set_cookie = res
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

    // 6. Authenticated request succeeds
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/logs")
                .header(header::COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body_bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json_val: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(json_val["total"], 0);

    // 7. Tampered cookie returns 401
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/logs")
                .header(header::COOKIE, format!("{cookie_pair}deadbeef"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn audit_mode_metrics_export_and_clear_logs() {
    let upstream = start_mock_http_server().await;
    let mut records = HashMap::new();
    records.insert("newapp.example.com".to_string(), vec![upstream]);

    let db = Database::open(Path::new(":memory:"), 1000).unwrap();
    let auth = AuthConfig::new(None, Some("test-secret"), false);
    let policy = ProxyPolicy::for_testing(vec![upstream.port()], vec![upstream.port()], false);
    let resolver = Arc::new(MapResolver { records });

    let (app_state, proxy_ctx) = egress_guard::init_state_with_options(
        db.clone(),
        auth,
        policy,
        resolver,
        egress_guard::RuntimeOptions {
            audit_mode: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let proxy_task = tokio::spawn(serve_proxy(proxy_listener, proxy_ctx, shutdown_rx));

    // 1. In audit mode, unallowlisted domain is allowed through and logged as WOULD_DENY
    let req = format!(
        "GET http://newapp.example.com:{}/audit HTTP/1.1\r\nHost: newapp.example.com:{}\r\nConnection: close\r\n\r\n",
        upstream.port(),
        upstream.port()
    );
    let resp = send_raw_http(proxy_addr, &req).await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "expected 200 in audit mode: {resp}"
    );

    // 2. Port restriction remains strictly enforced even in audit mode
    let port_denied = send_raw_http(
        proxy_addr,
        "GET http://newapp.example.com:9999/ HTTP/1.1\r\nHost: newapp.example.com:9999\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(port_denied.starts_with("HTTP/1.1 403"));
    assert!(port_denied.contains("port_denied"));

    let app = build_router(app_state);

    // 3. Stats include total_would_deny and audit_mode=true
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/stats")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let stats: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(stats["audit_mode"], true);
    assert_eq!(stats["total_would_deny"], 1);
    assert_eq!(stats["total_denied"], 1);

    // 4. Prometheus metrics endpoint returns expected gauges/counters
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let metrics_text =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(metrics_text.contains("egress_guard_up 1"));
    assert!(metrics_text.contains("egress_guard_audit_mode 1"));
    assert!(metrics_text.contains(
        "egress_guard_requests_total{decision=\"WOULD_DENY\",reason=\"audit_not_in_allowlist\"} 1"
    ));

    // 5. Log export works in both CSV and JSON
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/logs/export?format=csv&decision=WOULD_DENY")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let csv =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(csv.contains("newapp.example.com"));
    assert!(csv.contains("WOULD_DENY"));

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/logs/export?format=json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let json_rows: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(json_rows.as_array().unwrap().len(), 2);

    // 6. Live-toggle audit_mode off -> immediately blocks unallowlisted domain with 403
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/settings")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "audit_mode": false }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let strict_resp = send_raw_http(proxy_addr, &req).await;
    assert!(strict_resp.starts_with("HTTP/1.1 403"));
    assert!(strict_resp.contains("not_in_allowlist"));

    // 7. Clear logs removes all rows
    let res = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/api/logs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let cleared: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(cleared["deleted"], 3);

    let _ = shutdown_tx.send(true);
    let _ = proxy_task.await;
}

#[tokio::test]
async fn default_allow_auto_record_and_deny_override() {
    let upstream = start_mock_http_server().await;
    let mut records = HashMap::new();
    records.insert("fresh.example.com".to_string(), vec![upstream]);
    records.insert("ads.example.com".to_string(), vec![upstream]);
    records.insert(
        "private.example.com".to_string(),
        vec!["127.0.0.1:80".parse().unwrap()],
    );

    let db = Database::open(Path::new(":memory:"), 1000).unwrap();
    let auth = AuthConfig::new(None, Some("test-secret"), false);
    let policy = ProxyPolicy::for_testing(vec![upstream.port()], vec![upstream.port()], false);
    let resolver = Arc::new(MapResolver {
        records: records.clone(),
    });

    let (app_state, proxy_ctx) = egress_guard::init_state_with_options(
        db.clone(),
        auth.clone(),
        policy,
        resolver,
        egress_guard::RuntimeOptions {
            default_allow: true,
            auto_record_domains: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let proxy_task = tokio::spawn(serve_proxy(proxy_listener, proxy_ctx, shutdown_rx));

    // 1. Default-allow passes unknown domain through and auto-records ALLOW rule
    let req_fresh = format!(
        "GET http://fresh.example.com:{}/hi HTTP/1.1\r\nHost: fresh.example.com:{}\r\nConnection: close\r\n\r\n",
        upstream.port(),
        upstream.port()
    );
    let resp = send_raw_http(proxy_addr, &req_fresh).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "expected 200: {resp}");
    tokio::time::sleep(Duration::from_millis(80)).await;

    let rules = db.list_allowlist().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].pattern, "fresh.example.com");
    assert_eq!(rules[0].action, egress_guard::allowlist::RuleAction::Allow);
    let fresh_id = rules[0].id;

    let logs = db
        .query_logs(LogFilter {
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(logs.items[0].decision, "ALLOWED");
    assert_eq!(logs.items[0].reason, "default_allow");

    // 2. Flip auto-recorded rule to DENY via PATCH -> immediately blocked (403 blocked_by_rule)
    let app = build_router(app_state);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/allowlist/{fresh_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "action": "DENY" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let blocked = send_raw_http(proxy_addr, &req_fresh).await;
    assert!(blocked.starts_with("HTTP/1.1 403"));
    assert!(blocked.contains("blocked_by_rule"));

    // 3. Explicit DENY rule overrides wildcard ALLOW rule (via upsert)
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/allowlist")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "pattern": ".example.com", "action": "ALLOW", "upsert": true })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/allowlist")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "pattern": "ads.example.com", "action": "DENY", "upsert": true })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let req_ads = format!(
        "GET http://ads.example.com:{}/ HTTP/1.1\r\nHost: ads.example.com:{}\r\nConnection: close\r\n\r\n",
        upstream.port(),
        upstream.port()
    );
    let ads_resp = send_raw_http(proxy_addr, &req_ads).await;
    assert!(ads_resp.starts_with("HTTP/1.1 403"));
    assert!(ads_resp.contains("blocked_by_rule"));

    // 4. Settings PATCH persists in SQLite
    let res = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/settings")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "default_action": "deny", "auto_record_domains": false }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        db.get_setting("default_action".to_string())
            .await
            .unwrap()
            .as_deref(),
        Some("deny")
    );
    assert_eq!(
        db.get_setting("auto_record_domains".to_string())
            .await
            .unwrap()
            .as_deref(),
        Some("false")
    );

    let _ = shutdown_tx.send(true);
    let _ = proxy_task.await;

    // 5. Verify SSRF & port blocks stay strictly enforced even in default_allow mode
    let strict_db = Database::open(Path::new(":memory:"), 1000).unwrap();
    let strict_policy = ProxyPolicy::strict(Duration::from_secs(2));
    let (_s_state, strict_ctx) = egress_guard::init_state_with_options(
        strict_db,
        auth,
        strict_policy,
        Arc::new(MapResolver { records }),
        egress_guard::RuntimeOptions {
            default_allow: true,
            auto_record_domains: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s_addr = s_listener.local_addr().unwrap();
    let (s_tx, s_rx) = watch::channel(false);
    let s_task = tokio::spawn(serve_proxy(s_listener, strict_ctx, s_rx));

    let ssrf_resp = send_raw_http(
        s_addr,
        "GET http://private.example.com/ HTTP/1.1\r\nHost: private.example.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(ssrf_resp.starts_with("HTTP/1.1 403"));
    assert!(ssrf_resp.contains("private_ip_blocked"));

    let port_resp = send_raw_http(
        s_addr,
        "GET http://fresh.example.com:8080/ HTTP/1.1\r\nHost: fresh.example.com:8080\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(port_resp.starts_with("HTTP/1.1 403"));
    assert!(port_resp.contains("port_denied"));

    let _ = s_tx.send(true);
    let _ = s_task.await;
}

#[tokio::test]
async fn tunnel_idle_timeout_closes_inactive_connect_and_logs_bytes() {
    let echo = start_mock_echo_server().await;
    let mut records = HashMap::new();
    records.insert("idle.example.com".to_string(), vec![echo]);

    let db = Database::open(Path::new(":memory:"), 1000).unwrap();
    db.insert_allowlist(
        "idle.example.com".to_string(),
        "global".to_string(),
        "".to_string(),
        true,
    )
    .await
    .unwrap();

    let auth = AuthConfig::new(None, Some("test-secret"), false);
    let policy = ProxyPolicy::for_testing(vec![80, 443], vec![echo.port()], false);
    let resolver = Arc::new(MapResolver { records });

    let (app_state, proxy_ctx) = egress_guard::init_state_with_options(
        db.clone(),
        auth,
        policy,
        resolver,
        egress_guard::RuntimeOptions {
            max_concurrent_connections: 32,
            header_timeout: Some(Duration::from_secs(5)),
            tunnel_idle_timeout: Some(Duration::from_millis(200)),
            shutdown_drain_timeout: Duration::from_secs(3),
            sse_keepalive: Duration::from_secs(10),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Verify /api/settings exposes configured connection & timeout values
    let app = build_router(app_state);
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/settings")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let settings: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(settings["max_concurrent_connections"], 32);
    assert_eq!(settings["proxy_header_timeout_secs"], 5);
    assert_eq!(settings["proxy_shutdown_drain_secs"], 3);
    assert_eq!(settings["sse_keepalive_secs"], 10);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(serve_proxy(listener, proxy_ctx, shutdown_rx));

    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let connect_req = format!(
        "CONNECT idle.example.com:{} HTTP/1.1\r\nHost: idle.example.com:{}\r\n\r\n",
        echo.port(),
        echo.port()
    );
    stream.write_all(connect_req.as_bytes()).await.unwrap();

    let mut hdr_buf = vec![0u8; 256];
    let n = stream.read(&mut hdr_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&hdr_buf[..n]).starts_with("HTTP/1.1 200"));

    let payload = b"ping-before-idle";
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, payload);

    // Stay idle: proxy must close the tunnel automatically within ~1s
    let mut eof_buf = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut eof_buf))
        .await
        .expect("idle tunnel should be closed by proxy timeout");
    assert_eq!(read_res.unwrap(), 0, "expected clean EOF on idle timeout");

    tokio::time::sleep(Duration::from_millis(80)).await;
    let logs = db
        .query_logs(LogFilter {
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(logs.items.len(), 1);
    assert_eq!(logs.items[0].bytes_sent, payload.len() as i64);
    assert_eq!(logs.items[0].bytes_received, payload.len() as i64);

    let _ = shutdown_tx.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn admin_allowed_cidrs_enforces_peer_ip_and_ignores_xff() {
    use axum::extract::ConnectInfo;

    let db = Database::open(Path::new(":memory:"), 1000).unwrap();
    let auth = AuthConfig::new(Some("secret-pass"), Some("fixed-key"), false);
    let policy = ProxyPolicy::strict(Duration::from_secs(2));
    let resolver = Arc::new(MapResolver {
        records: HashMap::new(),
    });

    let (app_state, _proxy_ctx) = egress_guard::init_state_with_options(
        db,
        auth,
        policy,
        resolver,
        egress_guard::RuntimeOptions {
            admin_allowed_cidrs: vec!["172.30.0.0/24".parse().unwrap()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    app_state
        .proxy_ready
        .store(true, std::sync::atomic::Ordering::Release);

    let app = build_router(app_state.clone());

    let req_from = |uri: &str, method: &str, peer: &str, extra_headers: Vec<(&str, &str)>| {
        let mut builder = Request::builder().method(method).uri(uri);
        for (k, v) in extra_headers {
            builder = builder.header(k, v);
        }
        let mut req = builder.body(Body::empty()).unwrap();
        let addr: SocketAddr = peer.parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        req
    };

    // Matching CIDR peer IP allowed (public health/login return 200; protected API returns 401 before login)
    assert_eq!(
        app.clone()
            .oneshot(req_from("/api/health", "GET", "172.30.0.5:43210", vec![]))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(req_from("/login", "GET", "172.30.0.5:43210", vec![]))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(req_from("/api/logs", "GET", "172.30.0.5:43210", vec![]))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Loopback always allowed even though not in ADMIN_ALLOWED_CIDRS
    assert_eq!(
        app.clone()
            .oneshot(req_from("/api/health", "GET", "127.0.0.1:43210", vec![]))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(req_from("/api/health", "GET", "[::1]:43210", vec![]))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // IPv4-mapped IPv6 matching CIDR allowed; non-matching rejected
    assert_eq!(
        app.clone()
            .oneshot(req_from(
                "/api/health",
                "GET",
                "[::ffff:172.30.0.5]:43210",
                vec![]
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(req_from(
                "/api/health",
                "GET",
                "[::ffff:172.20.0.10]:43210",
                vec![]
            ))
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Non-matching peer IP rejected with 403 before health, login, auth, or API handlers run
    for (method, path) in [
        ("GET", "/api/health"),
        ("GET", "/login"),
        ("POST", "/api/auth/login"),
        ("GET", "/api/logs"),
    ] {
        assert_eq!(
            app.clone()
                .oneshot(req_from(path, method, "172.20.0.10:55555", vec![]))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN,
            "expected 403 for {method} {path}"
        );
    }

    // Spoofed X-Forwarded-For / X-Real-IP headers MUST NOT bypass CIDR enforcement
    let spoof_cases = [
        vec![("x-forwarded-for", "172.30.0.5")],
        vec![("x-forwarded-for", "127.0.0.1")],
        vec![("x-forwarded-for", "172.30.0.5, 172.20.0.10")],
        vec![("x-real-ip", "172.30.0.5")],
    ];
    for headers in spoof_cases {
        assert_eq!(
            app.clone()
                .oneshot(req_from("/api/health", "GET", "172.20.0.10:55555", headers))
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    // Real TCP serve_admin listener populates ConnectInfo and allows loopback healthcheck
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(serve_admin(listener, app_state, shutdown_rx));

    let resp = send_raw_http(
        addr,
        "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "expected 200 from loopback healthcheck, got: {resp}"
    );

    let _ = shutdown_tx.send(true);
    let _ = task.await;
}

#[tokio::test]
async fn per_client_allowlist_scoping_and_api() {
    let upstream = start_mock_http_server().await;
    let mut records = HashMap::new();
    for host in [
        "api.openai.com",
        "api.anthropic.com",
        "huggingface.co",
        "global.example.com",
        "iponly.example.com",
    ] {
        records.insert(host.to_string(), vec![upstream]);
    }

    let db = Database::open(Path::new(":memory:"), 1000).unwrap();
    let auth = AuthConfig::new(None, Some("test-secret"), false);
    let policy = ProxyPolicy::for_testing(vec![upstream.port()], vec![upstream.port()], false);
    let resolver = Arc::new(MapResolver { records });

    let (app_state, proxy_ctx) =
        init_state(db.clone(), auth, policy, resolver, Duration::from_secs(5))
            .await
            .unwrap();

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let proxy_task = tokio::spawn(serve_proxy(proxy_listener, proxy_ctx, shutdown_rx));

    let app = build_router(app_state);

    // 1. Omitted `client` defaults to "*"
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/allowlist")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "pattern": "global.example.com" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let created: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(created["client"], "*");

    // 2. Duplicate domain allowed across different clients; duplicate (client, pattern) returns 409
    for client in ["hermes", "moneyeasy"] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/allowlist")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "pattern": ".openai.com", "client": client }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
    }

    let dup_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/allowlist")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "pattern": ".openai.com", "client": "HERMES" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_res.status(), StatusCode::CONFLICT);

    // 3. Import multi-client + single-client + explicit IP rules
    let import_text = "\
hermes,moneyeasy:.anthropic.com # shared LLM
immich-machine-learning:.huggingface.co # ML models
rclone-manager:.amazonaws.com # backup remote
127.0.0.1:iponly.example.com # explicit IP rule
";
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/allowlist/import")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "text": import_text }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let summary: Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(summary["inserted"], 5);
    assert_eq!(summary["errors"].as_array().unwrap().len(), 0);

    let proxy_get = |host: &str| {
        let req = format!(
            "GET http://{host}:{}/ HTTP/1.1\r\nHost: {host}:{}\r\nConnection: close\r\n\r\n",
            upstream.port(),
            upstream.port()
        );
        async move { send_raw_http(proxy_addr, &req).await }
    };

    // 4. Label 127.0.0.1 as `hermes`
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/sources")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "cidr": "127.0.0.1", "label": "hermes" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let hermes_src_id =
        serde_json::from_slice::<Value>(&res.into_body().collect().await.unwrap().to_bytes())
            .unwrap()["id"]
            .as_i64()
            .unwrap();

    assert!(
        proxy_get("api.openai.com")
            .await
            .starts_with("HTTP/1.1 200")
    );
    assert!(
        proxy_get("api.anthropic.com")
            .await
            .starts_with("HTTP/1.1 200")
    );
    assert!(
        proxy_get("global.example.com")
            .await
            .starts_with("HTTP/1.1 200")
    );
    assert!(
        proxy_get("huggingface.co")
            .await
            .starts_with("HTTP/1.1 403")
    );

    // 5. Switch 127.0.0.1 to `immich-machine-learning`
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/sources/{hermes_src_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/sources")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "cidr": "127.0.0.1", "label": "immich-machine-learning" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let ml_src_id =
        serde_json::from_slice::<Value>(&res.into_body().collect().await.unwrap().to_bytes())
            .unwrap()["id"]
            .as_i64()
            .unwrap();

    assert!(
        proxy_get("huggingface.co")
            .await
            .starts_with("HTTP/1.1 200")
    );
    assert!(
        proxy_get("global.example.com")
            .await
            .starts_with("HTTP/1.1 200")
    );
    assert!(
        proxy_get("api.openai.com")
            .await
            .starts_with("HTTP/1.1 403")
    );

    // 6. Remove label -> fallback matches `*` and explicit IP rule, never named client rules
    let res = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/sources/{ml_src_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    assert!(
        proxy_get("global.example.com")
            .await
            .starts_with("HTTP/1.1 200")
    );
    assert!(
        proxy_get("iponly.example.com")
            .await
            .starts_with("HTTP/1.1 200")
    );
    assert!(
        proxy_get("api.openai.com")
            .await
            .starts_with("HTTP/1.1 403")
    );
    assert!(
        proxy_get("huggingface.co")
            .await
            .starts_with("HTTP/1.1 403")
    );

    let _ = shutdown_tx.send(true);
    let _ = proxy_task.await;
}
