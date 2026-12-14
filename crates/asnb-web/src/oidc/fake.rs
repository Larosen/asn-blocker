//! A fake OpenID Connect provider on a random local port, for tests and demo mode. Signing keys are ES256; claims,
//! delays and faults are configurable.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// How an ID token is signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signing {
    Es256,
    /// `alg: none` without a signature.
    NoneAlg,
    /// HS256 with the client secret.
    Hs256,
    /// ES256 with a `kid` the key set does not have.
    UnknownKid,
}

/// Behaviour that can be changed while a test runs.
#[derive(Debug, Clone)]
pub struct Faults {
    pub discovery_delay: Duration,
    /// The key set is not JSON.
    pub jwks_garbage: bool,
    /// The token endpoint answers this status instead of exchanging the code.
    pub token_status: Option<u16>,
    /// `token_endpoint_auth_methods_supported`.
    pub auth_methods: Vec<String>,
    pub end_session: bool,
    /// The userinfo answer, if the provider has that endpoint.
    pub userinfo: Option<Value>,
}

struct Issued {
    claims: Value,
    signing: Signing,
    nonce: String,
    challenge: String,
}

struct Inner {
    base: Mutex<String>,
    now: Mutex<f64>,
    client_id: String,
    client_secret: String,
    key_pem: String,
    x: String,
    y: String,
    faults: Mutex<Faults>,
    codes: Mutex<HashMap<String, Issued>>,
    jwks_hits: AtomicUsize,
    counter: AtomicUsize,
}

#[derive(Clone)]
pub struct FakeProvider {
    inner: Arc<Inner>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl FakeProvider {
    /// Starts the provider; its clock reads `now`. A `client_secret` that is empty makes a public client.
    pub async fn start(now: f64, client_id: &str, client_secret: &str) -> std::io::Result<FakeProvider> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let raw = key.public_key_raw().to_vec();
        if raw.len() != 65 {
            return Err(std::io::Error::other("unexpected public key"));
        }
        let inner = Arc::new(Inner {
            base: Mutex::new(String::new()),
            now: Mutex::new(now),
            client_id: client_id.to_owned(),
            client_secret: client_secret.to_owned(),
            key_pem: key.serialize_pem(),
            x: B64.encode(&raw[1..33]),
            y: B64.encode(&raw[33..65]),
            faults: Mutex::new(Faults {
                discovery_delay: Duration::ZERO,
                jwks_garbage: false,
                token_status: None,
                auth_methods: vec!["client_secret_basic".to_owned(), "client_secret_post".to_owned()],
                end_session: true,
                userinfo: None,
            }),
            codes: Mutex::new(HashMap::new()),
            jwks_hits: AtomicUsize::new(0),
            counter: AtomicUsize::new(0),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        *lock(&inner.base) = format!("http://{}", listener.local_addr()?);
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/authorize", get(authorize))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .route("/userinfo", get(userinfo))
            .with_state(inner.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(FakeProvider { inner })
    }

    /// The issuer URL to configure.
    pub fn issuer(&self) -> String {
        lock(&self.inner.base).clone()
    }

    pub fn set_now(&self, now: f64) {
        *lock(&self.inner.now) = now;
    }

    pub fn faults(&self, f: impl FnOnce(&mut Faults)) {
        f(&mut lock(&self.inner.faults));
    }

    /// How often the key set was fetched.
    pub fn jwks_hits(&self) -> usize {
        self.inner.jwks_hits.load(Ordering::SeqCst)
    }

    /// Plays the browser's visit at the provider: takes the authorization URL, remembers the request and returns the
    /// query (`code=…&state=…`) for the callback. `claims` override the default claims of the ID token (a `null`
    /// removes one).
    pub fn approve(&self, auth_url: &str, claims: Value, signing: Signing) -> Option<String> {
        let url = url::Url::parse(auth_url).ok()?;
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        let code = format!("code-{}", self.inner.counter.fetch_add(1, Ordering::SeqCst));
        lock(&self.inner.codes).insert(
            code.clone(),
            Issued {
                claims,
                signing,
                nonce: q.get("nonce")?.clone(),
                challenge: q.get("code_challenge")?.clone(),
            },
        );
        Some(format!("code={code}&state={}", q.get("state")?))
    }
}

async fn discovery(State(s): State<Arc<Inner>>) -> Response {
    let (delay, methods, end) = {
        let f = lock(&s.faults);
        (f.discovery_delay, f.auth_methods.clone(), f.end_session)
    };
    tokio::time::sleep(delay).await;
    let base = lock(&s.base).clone();
    let mut doc = json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "jwks_uri": format!("{base}/jwks"),
        "userinfo_endpoint": format!("{base}/userinfo"),
        "id_token_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": methods,
    });
    if end {
        doc["end_session_endpoint"] = json!(format!("{base}/logout"));
    }
    axum::Json(doc).into_response()
}

/// Demo mode: the browser's visit at the provider, approved at once with the default claims.
async fn authorize(State(s): State<Arc<Inner>>, Query(q): Query<HashMap<String, String>>) -> Response {
    let (Some(redirect), Some(state), Some(nonce), Some(challenge)) = (
        q.get("redirect_uri"),
        q.get("state"),
        q.get("nonce"),
        q.get("code_challenge"),
    ) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let code = format!("code-{}", s.counter.fetch_add(1, Ordering::SeqCst));
    lock(&s.codes).insert(
        code.clone(),
        Issued {
            claims: json!({}),
            signing: Signing::Es256,
            nonce: nonce.clone(),
            challenge: challenge.clone(),
        },
    );
    let sep = if redirect.contains('?') { '&' } else { '?' };
    let to = format!(
        "{redirect}{sep}code={code}&state={}",
        url::form_urlencoded::byte_serialize(state.as_bytes()).collect::<String>()
    );
    ([(axum::http::header::LOCATION, to)], StatusCode::SEE_OTHER).into_response()
}

async fn jwks(State(s): State<Arc<Inner>>) -> Response {
    s.jwks_hits.fetch_add(1, Ordering::SeqCst);
    if lock(&s.faults).jwks_garbage {
        return "this is not json".into_response();
    }
    axum::Json(
        json!({"keys": [{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "k1", "x": s.x, "y": s.y}]}),
    )
    .into_response()
}

async fn userinfo(State(s): State<Arc<Inner>>) -> Response {
    match lock(&s.faults).userinfo.clone() {
        Some(v) => axum::Json(v).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn basic(headers: &HeaderMap) -> Option<(String, String)> {
    let v = headers.get("authorization")?.to_str().ok()?.strip_prefix("Basic ")?;
    let raw = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(v).ok()?).ok()?;
    let (id, secret) = raw.split_once(':')?;
    let dec = |s: &str| {
        url::form_urlencoded::parse(format!("k={s}").as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
    };
    Some((dec(id)?, dec(secret).unwrap_or_default()))
}

fn invalid_client() -> Response {
    (StatusCode::UNAUTHORIZED, axum::Json(json!({"error": "invalid_client"}))).into_response()
}

async fn token(State(s): State<Arc<Inner>>, headers: HeaderMap, Form(f): Form<HashMap<String, String>>) -> Response {
    if let Some(code) = lock(&s.faults).token_status {
        return StatusCode::from_u16(code)
            .unwrap_or(StatusCode::BAD_GATEWAY)
            .into_response();
    }
    let (id, secret) = match basic(&headers) {
        Some(p) => p,
        None => (
            f.get("client_id").cloned().unwrap_or_default(),
            f.get("client_secret").cloned().unwrap_or_default(),
        ),
    };
    if id != s.client_id || secret != s.client_secret {
        return invalid_client();
    }
    let Some(issued) = f.get("code").and_then(|c| lock(&s.codes).remove(c)) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_grant"}))).into_response();
    };
    let verifier = f.get("code_verifier").map_or("", String::as_str);
    if B64.encode(Sha256::digest(verifier.as_bytes())) != issued.challenge {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_grant"}))).into_response();
    }
    let now = *lock(&s.now);
    let base = lock(&s.base).clone();
    let mut claims = json!({
        "iss": base, "sub": "user-1", "aud": s.client_id, "iat": now, "exp": now + 300.0,
        "nonce": issued.nonce, "preferred_username": "alice", "email": "alice@example.org",
    });
    if let (Some(obj), Some(over)) = (claims.as_object_mut(), issued.claims.as_object()) {
        for (k, v) in over {
            if v.is_null() {
                obj.remove(k);
            } else {
                obj.insert(k.clone(), v.clone());
            }
        }
    }
    let Some(id_token) = sign(&s, &claims, &issued.signing) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    axum::Json(json!({"id_token": id_token, "access_token": "access-1", "token_type": "Bearer"})).into_response()
}

fn sign(s: &Inner, claims: &Value, how: &Signing) -> Option<String> {
    match how {
        Signing::NoneAlg => {
            let h = B64.encode(br#"{"alg":"none","typ":"JWT"}"#);
            Some(format!("{h}.{}.", B64.encode(serde_json::to_vec(claims).ok()?)))
        }
        Signing::Hs256 => {
            let mut h = Header::new(Algorithm::HS256);
            h.kid = Some("k1".to_owned());
            jsonwebtoken::encode(&h, claims, &EncodingKey::from_secret(s.client_secret.as_bytes()).ok()?).ok()
        }
        Signing::Es256 | Signing::UnknownKid => {
            let mut h = Header::new(Algorithm::ES256);
            h.kid = Some(if *how == Signing::Es256 { "k1" } else { "other" }.to_owned());
            jsonwebtoken::encode(&h, claims, &EncodingKey::from_ec_pem(s.key_pem.as_bytes()).ok()?).ok()
        }
    }
}
