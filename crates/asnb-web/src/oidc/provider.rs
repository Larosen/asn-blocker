//! The provider: discovery document, cached JWKS and ID token validation.

use std::time::Duration;

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::Value;
use tokio::time::Instant;

use super::OidcError;
use super::http::{Request, send};

/// Seconds of clock difference that are tolerated for `exp`, `iat` and `nbf`.
pub const LEEWAY: f64 = 60.0;
const JWKS_REFETCH: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
struct Document {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    userinfo_endpoint: Option<String>,
    end_session_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
    #[serde(default)]
    id_token_signing_alg_values_supported: Vec<String>,
}

pub struct Provider {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
    pub auth_methods: Vec<String>,
    algs: Vec<Algorithm>,
    jwks_uri: String,
    keys: tokio::sync::Mutex<(JwkSet, Instant)>,
}

fn parse_alg(name: &str) -> Option<Algorithm> {
    match name {
        "RS256" => Some(Algorithm::RS256),
        "RS384" => Some(Algorithm::RS384),
        "RS512" => Some(Algorithm::RS512),
        "ES256" => Some(Algorithm::ES256),
        "ES384" => Some(Algorithm::ES384),
        "EdDSA" => Some(Algorithm::EdDSA),
        _ => None,
    }
}

async fn fetch_keys(uri: &str) -> Result<JwkSet, OidcError> {
    let r = send(Request {
        url: uri.to_owned(),
        basic: None,
        bearer: None,
        form: None,
    })
    .await?;
    if r.status != 200 {
        return Err(OidcError::BadResponse);
    }
    serde_json::from_slice(&r.body).map_err(|_| OidcError::BadResponse)
}

/// Reads the discovery document of `issuer` and the key set it points to.
pub async fn discover(issuer: &str) -> Result<Provider, OidcError> {
    let wanted = issuer.trim_end_matches('/');
    let r = send(Request {
        url: format!("{wanted}/.well-known/openid-configuration"),
        basic: None,
        bearer: None,
        form: None,
    })
    .await?;
    if r.status != 200 {
        return Err(OidcError::BadResponse);
    }
    let doc: Document = serde_json::from_slice(&r.body).map_err(|_| OidcError::BadResponse)?;
    if doc.issuer.trim_end_matches('/') != wanted {
        return Err(OidcError::BadResponse);
    }
    let mut algs: Vec<Algorithm> = doc
        .id_token_signing_alg_values_supported
        .iter()
        .filter_map(|a| parse_alg(a))
        .collect();
    if doc.id_token_signing_alg_values_supported.is_empty() {
        algs.push(Algorithm::RS256);
    }
    let set = fetch_keys(&doc.jwks_uri).await?;
    Ok(Provider {
        issuer: doc.issuer,
        authorization_endpoint: doc.authorization_endpoint,
        token_endpoint: doc.token_endpoint,
        userinfo_endpoint: doc.userinfo_endpoint,
        end_session_endpoint: doc.end_session_endpoint,
        auth_methods: doc.token_endpoint_auth_methods_supported,
        algs,
        jwks_uri: doc.jwks_uri,
        keys: tokio::sync::Mutex::new((set, Instant::now())),
    })
}

impl Provider {
    async fn key_for(&self, kid: Option<&str>) -> Result<DecodingKey, OidcError> {
        let mut guard = self.keys.lock().await;
        for attempt in 0..2 {
            let found = guard
                .0
                .keys
                .iter()
                .find(|k| kid.is_none_or(|id| k.common.key_id.as_deref() == Some(id)));
            let single = kid.is_none() && guard.0.keys.len() == 1;
            if let Some(jwk) = found.filter(|_| kid.is_some() || single) {
                return DecodingKey::from_jwk(jwk).map_err(|_| OidcError::InvalidToken("unusable signing key"));
            }
            if attempt == 1 || guard.1.elapsed() < JWKS_REFETCH {
                break;
            }
            let fresh = fetch_keys(&self.jwks_uri).await;
            guard.1 = Instant::now();
            guard.0 = fresh?;
        }
        Err(OidcError::InvalidToken("unknown signing key"))
    }

    /// Checks signature and claims of `token` and returns its claims.
    pub async fn validate(&self, token: &str, client_id: &str, nonce: &str, now: f64) -> Result<Value, OidcError> {
        let bad = OidcError::InvalidToken;
        let header = decode_header(token).map_err(|_| bad("unsupported or malformed header"))?;
        if !self.algs.contains(&header.alg) {
            return Err(bad("signature algorithm not allowed"));
        }
        let key = self.key_for(header.kid.as_deref()).await?;
        let mut v = Validation::new(header.alg);
        v.validate_exp = false;
        v.validate_nbf = false;
        v.required_spec_claims.clear();
        v.set_issuer(&[self.issuer.as_str()]);
        v.set_audience(&[client_id]);
        let claims: Value = decode::<Value>(token, &key, &v)
            .map_err(|e| {
                use jsonwebtoken::errors::ErrorKind::{
                    InvalidAudience, InvalidIssuer, InvalidSignature, MissingRequiredClaim,
                };
                match e.kind() {
                    InvalidSignature => bad("bad signature"),
                    InvalidIssuer => bad("wrong issuer"),
                    InvalidAudience => bad("wrong audience"),
                    MissingRequiredClaim(_) => bad("a required claim is missing"),
                    _ => bad("malformed token"),
                }
            })?
            .claims;
        if claims.get("iss").and_then(Value::as_str).is_none() {
            return Err(bad("wrong issuer"));
        }
        let num = |k: &str| claims.get(k).and_then(Value::as_f64);
        let exp = num("exp").ok_or_else(|| bad("no expiry"))?;
        if exp + LEEWAY < now {
            return Err(bad("expired"));
        }
        if num("iat").is_some_and(|iat| iat - LEEWAY > now) {
            return Err(bad("issued in the future (check the clock)"));
        }
        if num("nbf").is_some_and(|nbf| nbf - LEEWAY > now) {
            return Err(bad("not valid yet (check the clock)"));
        }
        let auds: Vec<&str> = match claims.get("aud") {
            Some(Value::String(a)) => vec![a.as_str()],
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !auds.contains(&client_id) {
            return Err(bad("wrong audience"));
        }
        if auds.len() > 1 && claims.get("azp").and_then(Value::as_str) != Some(client_id) {
            return Err(bad("several audiences without a matching azp"));
        }
        if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
            return Err(bad("wrong nonce"));
        }
        Ok(claims)
    }
}
