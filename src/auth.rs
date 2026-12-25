use crate::admin::AppState;
use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

const COOKIE_NAME: &str = "egress_session";
const DEFAULT_SESSION_TTL_SECS: i64 = 7 * 24 * 60 * 60;

#[derive(Clone)]
pub struct AuthConfig {
    password_hash: Option<[u8; 32]>,
    signing_key: [u8; 32],
    cookie_secure: bool,
    session_ttl_secs: i64,
}

impl AuthConfig {
    pub fn new(
        app_password: Option<&str>,
        session_secret: Option<&str>,
        cookie_secure: bool,
    ) -> Self {
        Self::with_ttl(
            app_password,
            session_secret,
            cookie_secure,
            DEFAULT_SESSION_TTL_SECS,
        )
    }

    pub fn with_ttl(
        app_password: Option<&str>,
        session_secret: Option<&str>,
        cookie_secure: bool,
        session_ttl_secs: i64,
    ) -> Self {
        let password_hash = app_password
            .filter(|p| !p.is_empty())
            .map(|p| sha256_bytes(p.as_bytes()));

        let signing_key = match session_secret.filter(|s| !s.is_empty()) {
            Some(secret) => sha256_bytes(secret.as_bytes()),
            None => {
                let mut key = [0u8; 32];
                getrandom::fill(&mut key).expect("OS CSPRNG failed");
                key
            }
        };

        Self {
            password_hash,
            signing_key,
            cookie_secure,
            session_ttl_secs: session_ttl_secs.max(60),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.password_hash.is_some()
    }

    pub fn verify_password(&self, candidate: &str) -> bool {
        let Some(expected) = &self.password_hash else {
            return true;
        };
        let actual = sha256_bytes(candidate.as_bytes());
        bool::from(actual.ct_eq(expected))
    }

    pub fn issue_session_cookie(&self) -> String {
        let ttl = self.session_ttl_secs;
        let exp = Utc::now().timestamp() + ttl;
        let sig = self.sign(exp);
        let sig_hex = hex::encode(sig);
        let secure = if self.cookie_secure { "; Secure" } else { "" };
        format!(
            "{COOKIE_NAME}={exp}.{sig_hex}; HttpOnly; SameSite=Lax; Path=/; Max-Age={ttl}{secure}"
        )
    }

    pub fn clear_session_cookie(&self) -> String {
        let secure = if self.cookie_secure { "; Secure" } else { "" };
        format!("{COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure}")
    }

    pub fn verify_cookie_header(&self, cookie_header: &str) -> bool {
        if !self.is_enabled() {
            return true;
        }
        let Some(token) = extract_cookie(cookie_header, COOKIE_NAME) else {
            return false;
        };
        self.verify_token(token)
    }

    fn verify_token(&self, token: &str) -> bool {
        let Some((exp_str, sig_hex)) = token.split_once('.') else {
            return false;
        };
        let Ok(exp) = exp_str.parse::<i64>() else {
            return false;
        };
        if exp <= Utc::now().timestamp() {
            return false;
        }
        let Ok(provided_sig) = hex::decode(sig_hex) else {
            return false;
        };
        let expected_sig = self.sign(exp);
        if provided_sig.len() != expected_sig.len() {
            return false;
        }
        bool::from(provided_sig.as_slice().ct_eq(&expected_sig))
    }

    fn sign(&self, exp: i64) -> Vec<u8> {
        let mut mac =
            HmacSha256::new_from_slice(&self.signing_key).expect("HMAC accepts any key length");
        mac.update(exp.to_string().as_bytes());
        mac.finalize().into_bytes().to_vec()
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn extract_cookie<'a>(cookie_header: &'a str, name: &str) -> Option<&'a str> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

/// Axum middleware enforcing session cookie auth.
/// Explicitly ignores spoofable proxy headers such as `X-Forwarded-User`.
pub async fn auth_middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if !state.auth.is_enabled() {
        return next.run(req).await;
    }

    let authorized = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(|h| state.auth.verify_cookie_header(h))
        .unwrap_or(false);

    if authorized {
        return next.run(req).await;
    }

    if req.uri().path().starts_with("/api/") {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response()
    } else {
        Redirect::to("/login").into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_and_signed_cookie_verification() {
        let auth = AuthConfig::new(Some("super-secret"), Some("signing-key"), false);
        assert!(auth.is_enabled());
        assert!(auth.verify_password("super-secret"));
        assert!(!auth.verify_password("wrong"));
        assert!(!auth.verify_password("super-secret "));

        let cookie = auth.issue_session_cookie();
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));

        let kv = cookie.split(';').next().unwrap();
        assert!(auth.verify_cookie_header(kv));
        assert!(auth.verify_cookie_header(&format!("other=1; {kv}; foo=bar")));

        // Tamper signature
        let tampered = format!("{kv}00");
        assert!(!auth.verify_cookie_header(&tampered));

        // Expired token
        let past_exp = Utc::now().timestamp() - 10;
        let past_sig = hex::encode(auth.sign(past_exp));
        let expired = format!("{COOKIE_NAME}={past_exp}.{past_sig}");
        assert!(!auth.verify_cookie_header(&expired));
    }
}
