//! `GET /palette`: the networks that the command palette offers for what was typed.

use askama::Template;
use asnb_net::clean;
use asnb_store::asn_names;
use asnb_store::policies::Block;
use asnb_store::policies::rules;
use axum::Router;
use axum::extract::{Query, State};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;

use super::hxutil::render;
use crate::auth::Identity;
use crate::{AppState, WebError};

const LIMIT: u32 = 6;

pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/palette", get(palette))
}

#[derive(Deserialize, Default)]
struct Q {
    #[serde(default)]
    q: String,
}

struct Hit {
    asn: u32,
    name: String,
    /// Tag class and label of an existing rule.
    rule: Option<(&'static str, &'static str)>,
}

#[derive(Template)]
#[template(path = "palette_hits.html")]
struct Hits {
    hits: Vec<Hit>,
}

async fn palette(State(state): State<AppState>, _ident: Identity, Query(q): Query<Q>) -> Result<Response, WebError> {
    let text = q.q.trim().to_owned();
    let hits = if text.chars().count() < 2 {
        Vec::new()
    } else {
        state
            .db()
            .read(move |c| Ok((asn_names::search(c, &text, LIMIT)?, rules::list(c)?)))
            .await
            .map(|(found, existing)| {
                found
                    .into_iter()
                    .map(|n| Hit {
                        rule: existing.iter().find(|r| r.asn == n.asn).map(|r| match r.action {
                            Block::Ban => ("block", "Block"),
                            Block::Captcha => ("captcha", "Captcha"),
                        }),
                        asn: n.asn,
                        name: clean(&n.name, 200),
                    })
                    .collect()
            })?
    };
    Ok(Html(render(&Hits { hits })?).into_response())
}
