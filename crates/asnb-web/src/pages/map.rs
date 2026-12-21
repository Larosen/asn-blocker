//! The coverage grid of the IPv4 map, computed from the applied state and cached until that changes.

use std::io::Write as _;
use std::net::Ipv4Addr;
use std::sync::Arc;

use askama::Template;
use asnb_net::map::{Coverage, is_reserved_block};
use asnb_net::{IpNet, parse_lenient};
use asnb_store::runs;
use asnb_store::settings::{self, keys};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde::Deserialize;

use super::hxutil::render;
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

/// Ranges shown for one cell.
const CELL_ROWS: usize = 50;

struct CellRow {
    class: &'static str,
    label: &'static str,
    range: String,
    /// An address inside both the range and the cell.
    first: Ipv4Addr,
}

#[derive(Template)]
#[template(path = "map_cell.html")]
struct Cell {
    cell: String,
    reserved: bool,
    rows: Vec<CellRow>,
    more: usize,
}

/// The first address that `net` and the network of `len` bits that starts at the /16 number `block` share.
fn shared(net: &IpNet, block: u16, len: u32) -> Option<Ipv4Addr> {
    let IpNet::V4(net) = net else { return None };
    let (start, end) = (u32::from(net.network()), u32::from(net.broadcast()));
    let low = u32::from(block) << 16;
    let high = low | (u32::MAX >> len);
    (start <= high && end >= low).then(|| Ipv4Addr::from(start.max(low)))
}

#[derive(Deserialize)]
pub(crate) struct CellQ {
    len: u32,
}

/// `GET /overview/cell/{block}?len=8|16`: the applied ranges inside one tile of the map. `block` is the number of the
/// network's first /16.
pub(crate) async fn cell(
    State(state): State<AppState>,
    _ident: Identity,
    Path(block): Path<u16>,
    Query(q): Query<CellQ>,
) -> Result<Response, WebError> {
    if !(q.len == 16 || q.len == 8 && block & 255 == 0) {
        return Err(WebError::status(StatusCode::BAD_REQUEST, "Not a tile of the map"));
    }
    let applied = state.db().read(runs::applied).await?;
    let mut rows = Vec::new();
    for (list, class, label) in [
        (&applied.ban, "block", "Block"),
        (&applied.captcha, "captcha", "Captcha"),
    ] {
        rows.extend(parse_lenient(list.iter().map(String::as_str)).iter().filter_map(|net| {
            shared(net, block, q.len).map(|first| CellRow {
                class,
                label,
                range: net.to_string(),
                first,
            })
        }));
    }
    rows.sort_by_key(|r| r.first);
    let more = rows.len().saturating_sub(CELL_ROWS);
    rows.truncate(CELL_ROWS);
    let html = render(&Cell {
        cell: format!("{}.{}.0.0/{}", block >> 8, block & 255, q.len),
        reserved: (block..=block | (0xffff_u32 >> q.len) as u16).all(is_reserved_block),
        rows,
        more,
    })?;
    Ok(Html(html).into_response())
}
