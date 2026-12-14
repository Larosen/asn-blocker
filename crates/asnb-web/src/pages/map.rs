//! The coverage grid of the IPv4 map, computed from the applied state and cached until that changes.

use std::io::Write as _;
use std::sync::Arc;

use asnb_net::IpNet;
use asnb_net::map::Coverage;
use asnb_store::runs;
use asnb_store::settings::{self, keys};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use flate2::Compression;
use flate2::write::GzEncoder;

use crate::auth::Identity;
use crate::{AppState, WebError};

/// What the map and the Overview figures need, for one applied state.
pub struct MapData {
    key: (i64, Option<i64>),
    pub raw: Vec<u8>,
    pub gz: Vec<u8>,
    pub ban_addresses: u64,
    pub captcha_addresses: u64,
    pub v6_ranges: usize,
}

/// The data of the current applied state. It is recomputed when `applied_rev` or the last finished apply run changed.
pub(crate) async fn current(state: &AppState) -> Result<Arc<MapData>, WebError> {
    let mut cache = state.map_cache().lock().await;
    let key = state
        .db()
        .read(|c| {
            Ok((
                settings::get_strict(c, &keys::APPLIED_REV)?,
                runs::last_apply(c, true)?.map(|r| r.id),
            ))
        })
        .await?;
    if let Some(data) = cache.as_ref().filter(|d| d.key == key) {
        return Ok(data.clone());
    }
    let applied = state.db().read(runs::applied).await?;
    let data = tokio::task::spawn_blocking(move || compute(key, &applied.ban, &applied.captcha))
        .await
        .map_err(|e| WebError::Internal(format!("map task: {e}")))??;
    let data = Arc::new(data);
    *cache = Some(data.clone());
    Ok(data)
}

fn compute(key: (i64, Option<i64>), ban: &[String], captcha: &[String]) -> Result<MapData, WebError> {
    let parse = |list: &[String]| -> Vec<IpNet> { list.iter().filter_map(|s| s.parse().ok()).collect() };
    let coverage = Coverage::from_ranges(&parse(ban), &parse(captcha));
    let raw = coverage.to_bytes();
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&raw)
        .map_err(|e| WebError::Internal(format!("gzip: {e}")))?;
    let gz = enc.finish().map_err(|e| WebError::Internal(format!("gzip: {e}")))?;
    Ok(MapData {
        key,
        raw,
        gz,
        ban_addresses: coverage.ban_addresses(),
        captcha_addresses: coverage.captcha_addresses(),
        v6_ranges: coverage.v6_ranges(),
    })
}

/// `GET /overview/map.bin`: 65,536 ban bytes then 65,536 captcha bytes, gzip when the client accepts it.
pub(crate) async fn map_bin(
    State(state): State<AppState>,
    _ident: Identity,
    headers: HeaderMap,
) -> Result<Response, WebError> {
    let data = current(&state).await?;
    let gzip = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("gzip"));
    let mut r = if gzip {
        let mut r = data.gz.clone().into_response();
        r.headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        r
    } else {
        data.raw.clone().into_response()
    };
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    Ok(r)
}
