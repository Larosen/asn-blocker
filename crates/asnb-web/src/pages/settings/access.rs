//! The Sign-in & access tab: sign-in settings and mode switching with lock-out checks (H-8.1, H-8.3).

use askama::Template;
use asnb_net::clean;
use asnb_store::settings::{self, AuthMode, keys};
use asnb_store::{StoreError, audit, sessions};
use axum::Router;
use axum::extract::{Form, State};
use axum::http::header;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use serde::Deserialize;
use serde_json::json;

use crate::auth::{self, Identity, Subject, peer_addr};
use crate::routes::setup::{
    already_set, check_password, check_public_url_origin, clean_public_url, hash_in_slot, lines, reserved,
    unprocessable, valid_header_name, valid_username,
};
use crate::{AppState, WebError, net, oidc};

pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/settings/access", get(access_page).post(access_post))
}

/// The sign-in settings as posted. Blank text fields mean "default" or "none".
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct AccessForm {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub mode: String,
    pub public_url: String,
    pub user_header: String,
    pub trusted_proxies: String,
    pub username: String,
    pub password: String,
    pub oidc_issuer: String,
    pub oidc_client_id: String,
    pub oidc_client_secret: String,
    pub oidc_scopes: String,
    pub oidc_username_claim: String,
    pub oidc_groups_claim: String,
    pub oidc_allowed_users: String,
    pub oidc_allowed_groups: String,
    pub oidc_allow_any: String,
    pub oidc_local_fallback: String,
}

/// What the browser has to do after a save.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Saved {
    /// Saved, the session stays valid.
    Stay,
    /// The mode changed and all sessions ended: sign in again.
    Relogin,
    /// A switch to OIDC is pending: sign in with the provider to finish it.
    SignIn,
}

enum Plan {
    Proxy { header: String, entries: Vec<String> },
    Local { user: String, hash: Option<String> },
    Oidc(Box<OidcPlan>),
}

struct OidcPlan {
    issuer: String,
    client_id: String,
    secret: String,
    scopes: String,
    username_claim: String,
    groups_claim: String,
    users: Vec<String>,
    groups: Vec<String>,
    any: bool,
    fallback: bool,
    local: Option<(String, String)>,
}

/// Who a pending switch to OIDC belongs to: the user and session that saved the settings.
pub(crate) fn switch_owner(ident: &Identity) -> String {
    format!("{}|{}", ident.user, ident.session_hash.as_deref().unwrap_or_default())
}

struct Current {
    mode: Option<AuthMode>,
    users: Vec<String>,
    groups: Vec<String>,
    any: bool,
    local_user: String,
    has_hash: bool,
    issuer: Option<String>,
    client_id: String,
    secret: String,
}

async fn current(state: &AppState) -> Result<Current, WebError> {
    Ok(state
        .db()
        .read(|c| -> Result<Current, StoreError> {
            Ok(Current {
                mode: settings::get_strict(c, &keys::AUTH_MODE)?,
                users: settings::get_strict(c, &keys::OIDC_ALLOWED_USERS)?,
                groups: settings::get_strict(c, &keys::OIDC_ALLOWED_GROUPS)?,
                any: settings::get_strict(c, &keys::OIDC_ALLOW_ANY)?,
                local_user: settings::get_strict(c, &keys::LOCAL_USER)?,
                has_hash: settings::get_strict(c, &keys::LOCAL_PASSWORD_HASH)?.is_some(),
                issuer: settings::get_strict(c, &keys::OIDC_ISSUER)?,
                client_id: settings::get_strict(c, &keys::OIDC_CLIENT_ID)?,
                secret: settings::get_strict(c, &keys::OIDC_CLIENT_SECRET)?,
            })
        })
        .await?)
}

fn mode_name(mode: Option<AuthMode>) -> &'static str {
    match mode {
        Some(AuthMode::Proxy) => "proxy",
        Some(AuthMode::Local) => "local",
        Some(AuthMode::Oidc) => "oidc",
        None => "unset",
    }
}

fn or_default(text: &str, default: &str) -> String {
    let t = text.trim();
    if t.is_empty() { default.to_owned() } else { t.to_owned() }
}

/// Local credentials from the form: the password is hashed when given, and required while none is stored.
async fn local_credentials(
    state: &AppState,
    cur: &Current,
    req: &AccessForm,
) -> Result<(String, Option<String>), WebError> {
    let user = if req.username.is_empty() {
        cur.local_user.clone()
    } else {
        req.username.clone()
    };
    if !valid_username(&user) {
        return Err(unprocessable("Username: 1 to 64 letters, digits and . _ @ -"));
    }
    if req.password.is_empty() {
        if cur.has_hash {
            return Ok((user, None));
        }
        return Err(unprocessable("A password is required: none is stored yet"));
    }
    check_password(&req.password)?;
    let hash = hash_in_slot(state, req.password.clone()).await?;
    Ok((user, Some(hash)))
}

async fn proxy_plan(state: &AppState, parts: &Parts, req: &AccessForm) -> Result<Plan, WebError> {
    let header = or_default(&req.user_header, "Remote-User");
    if !valid_header_name(&header) {
        return Err(unprocessable("User header: 1 to 64 letters, digits and hyphens"));
    }
    if reserved(&header) {
        return Err(unprocessable(format!("{header} cannot be used as username header")));
    }
    let mut entries = Vec::new();
    for e in lines(&req.trusted_proxies) {
        entries.push(net::normalize_proxy(&e).map_err(unprocessable)?);
    }
    if entries.is_empty() {
        return Err(unprocessable(
            "At least one trusted proxy (container name, IP or CIDR) is required",
        ));
    }
    // This request has to pass the settings it is about to store.
    let trust = net::trust_from(state, entries.clone()).await;
    let peer = net::peer_with(&trust, peer_addr(parts));
    let mut values = parts.headers.get_all(header.as_str()).iter();
    let user = match (values.next(), values.next()) {
        (Some(v), None) => String::from_utf8_lossy(v.as_bytes()).trim().to_owned(),
        _ => String::new(),
    };
    if !peer.trusted || user.is_empty() {
        let with = if user.is_empty() { "without" } else { "with" };
        return Err(unprocessable(format!(
            "This request came from {} {with} header {header}. These settings would lock you out. Save them through \
             the reverse proxy with SSO.",
            peer.addr
        )));
    }
    Ok(Plan::Proxy { header, entries })
}

async fn oidc_plan(
    state: &AppState,
    cur: &Current,
    req: &AccessForm,
    public_url: &Option<String>,
) -> Result<Plan, WebError> {
    if public_url.is_none() {
        return Err(unprocessable(
            "Public URL is required for OpenID Connect (the redirect address)",
        ));
    }
    let issuer = req.oidc_issuer.trim().to_owned();
    let has_host = issuer
        .split_once("://")
        .is_some_and(|(scheme, rest)| matches!(scheme, "http" | "https") && !rest.is_empty());
    if !has_host {
        return Err(unprocessable("Issuer URL: an http(s) address is required"));
    }
    let client_id = req.oidc_client_id.trim().to_owned();
    if client_id.is_empty() {
        return Err(unprocessable("Client ID is required"));
    }
    let users = lines(&req.oidc_allowed_users);
    let groups = lines(&req.oidc_allowed_groups);
    let any = req.oidc_allow_any == "on";
    if users.is_empty() && groups.is_empty() && !any {
        return Err(unprocessable(
            "Add an allowed user or group, or tick that any account at this provider may sign in",
        ));
    }
    // The stored secret is reused only while issuer and client id stay the same.
    let same = cur.issuer.as_deref().map(|i| i.trim_end_matches('/')) == Some(issuer.trim_end_matches('/'))
        && cur.client_id == client_id;
    let secret = if !req.oidc_client_secret.is_empty() {
        req.oidc_client_secret.clone()
    } else if same {
        cur.secret.clone()
    } else {
        String::new()
    };
    let fallback = req.oidc_local_fallback == "on";
    let local = if fallback {
        let (user, hash) = local_credentials(state, cur, req).await?;
        hash.map(|h| (user, h))
    } else {
        None
    };
    oidc::discover(&issuer)
        .await
        .map_err(|e| unprocessable(format!("Discovery failed: {e}")))?;
    Ok(Plan::Oidc(Box::new(OidcPlan {
        issuer,
        client_id,
        secret,
        scopes: or_default(&req.oidc_scopes, "openid profile email"),
        username_claim: or_default(&req.oidc_username_claim, "preferred_username"),
        groups_claim: or_default(&req.oidc_groups_claim, "groups"),
        users,
        groups,
        any,
        fallback,
        local,
    })))
}

/// Validates and stores the sign-in settings. Changing to OIDC is only prepared: the old mode stays until
/// [`finish_oidc_switch`] runs after a successful sign-in with the provider.
pub async fn save_access(
    state: &AppState,
    ident: &Identity,
    req: AccessForm,
    parts: &Parts,
) -> Result<Saved, WebError> {
    let cur = current(state).await?;
    let public_url = clean_public_url(&req.public_url)?;
    if let Some(url) = &public_url {
        check_public_url_origin(state, parts, url).await?;
    }
    let plan = match req.mode.as_str() {
        "proxy" => proxy_plan(state, parts, &req).await?,
        "local" => {
            let (user, hash) = local_credentials(state, &cur, &req).await?;
            Plan::Local { user, hash }
        }
        "oidc" => oidc_plan(state, &cur, &req, &public_url).await?,
        _ => return Err(unprocessable("Choose a sign-in mode")),
    };
    let target = match &plan {
        Plan::Proxy { .. } => AuthMode::Proxy,
        Plan::Local { .. } => AuthMode::Local,
        Plan::Oidc(_) => AuthMode::Oidc,
    };
    let mut detail = json!({
        "mode": mode_name(Some(target)),
        "previous": mode_name(cur.mode),
        "public_url": public_url,
    });
    match &plan {
        Plan::Proxy { header, entries } => {
            detail["user_header"] = json!(header);
            detail["trusted_proxies"] = json!(entries);
        }
        Plan::Local { user, hash } => {
            detail["user"] = json!(user);
            detail["password_changed"] = json!(hash.is_some());
        }
        Plan::Oidc(p) => {
            detail["issuer"] = json!(p.issuer);
            detail["client_id"] = json!(p.client_id);
            detail["client_secret"] = json!(if p.secret.is_empty() { "" } else { "***" });
            detail["pending"] = json!(cur.mode != Some(AuthMode::Oidc));
        }
    }
    let changes_mode = cur.mode != Some(target) && target != AuthMode::Oidc;
    // Sessions outlive the settings that admitted them: a new password or user name, or other OIDC access rules,
    // end every session except the one that saved them. The saver stays signed in (they just proved themselves,
    // and may have no other way to correct a mistake); a rule that excludes them applies at their next sign-in.
    let ends_others = match &plan {
        Plan::Proxy { .. } => false,
        Plan::Local { user, hash } => hash.is_some() || *user != cur.local_user,
        Plan::Oidc(p) => {
            p.local.is_some()
                || (cur.mode == Some(AuthMode::Oidc)
                    && (cur.issuer.as_deref().map(|i| i.trim_end_matches('/')) != Some(p.issuer.trim_end_matches('/'))
                        || cur.client_id != p.client_id
                        || cur.users != p.users
                        || cur.groups != p.groups
                        || cur.any != p.any))
        }
    };
    let keep = ident.session_hash.clone();
    let pending = target == AuthMode::Oidc && cur.mode != Some(AuthMode::Oidc);
    let now = state.engine().env().now();
    let user = ident.user.clone();
    state
        .db()
        .write(move |tx| {
            settings::put(tx, &keys::PUBLIC_URL, &public_url)?;
            match plan {
                Plan::Proxy { header, entries } => {
                    settings::put(tx, &keys::AUTH_USER_HEADER, &header)?;
                    settings::put(tx, &keys::TRUSTED_PROXIES, &entries)?;
                    settings::put(tx, &keys::AUTH_MODE, &Some(AuthMode::Proxy))?;
                }
                Plan::Local { user, hash } => {
                    settings::put(tx, &keys::LOCAL_USER, &user)?;
                    if let Some(h) = hash {
                        settings::put(tx, &keys::LOCAL_PASSWORD_HASH, &Some(h))?;
                    }
                    settings::put(tx, &keys::AUTH_MODE, &Some(AuthMode::Local))?;
                }
                Plan::Oidc(p) => {
                    settings::put(tx, &keys::OIDC_ISSUER, &Some(p.issuer))?;
                    settings::put(tx, &keys::OIDC_CLIENT_ID, &p.client_id)?;
                    settings::put(tx, &keys::OIDC_CLIENT_SECRET, &p.secret)?;
                    settings::put(tx, &keys::OIDC_SCOPES, &p.scopes)?;
                    settings::put(tx, &keys::OIDC_USERNAME_CLAIM, &p.username_claim)?;
                    settings::put(tx, &keys::OIDC_GROUPS_CLAIM, &p.groups_claim)?;
                    settings::put(tx, &keys::OIDC_ALLOWED_USERS, &p.users)?;
                    settings::put(tx, &keys::OIDC_ALLOWED_GROUPS, &p.groups)?;
                    settings::put(tx, &keys::OIDC_ALLOW_ANY, &p.any)?;
                    settings::put(tx, &keys::OIDC_LOCAL_FALLBACK, &p.fallback)?;
                    if let Some((u, h)) = p.local {
                        settings::put(tx, &keys::LOCAL_USER, &u)?;
                        settings::put(tx, &keys::LOCAL_PASSWORD_HASH, &Some(h))?;
                    }
                }
            }
            if changes_mode {
                sessions::delete_all(tx)?;
            } else if ends_others {
                let own = keep.and_then(|h| sessions::user_for(tx, &h, now).ok().flatten().map(|u| (h, u)));
                sessions::delete_all(tx)?;
                if let Some((h, u)) = own {
                    sessions::create(tx, &h, &u, now, auth::SESSION_TTL)?;
                }
            }
            audit::record(tx, now, &user, "settings.access", Some(&detail))?;
            Ok(())
        })
        .await?;
    if pending {
        state.auth().oidc_switch.start(now, switch_owner(ident));
        Ok(Saved::SignIn)
    } else if changes_mode {
        Ok(Saved::Relogin)
    } else {
        Ok(Saved::Stay)
    }
}

/// Called by the OIDC callback after the first sign-in of a pending switch: sets the mode, ends all other sessions
/// and audits `settings.access`.
pub(crate) async fn finish_oidc_switch(state: &AppState, user: &str) -> Result<(), WebError> {
    let now = state.engine().env().now();
    if !state.auth().oidc_switch.open(now) {
        return Err(WebError::status(
            axum::http::StatusCode::FORBIDDEN,
            "The switch has expired, please save the settings again",
        ));
    }
    let user = clean(user, 200);
    let done = state
        .db()
        .write(move |tx| {
            let previous = settings::get_strict(tx, &keys::AUTH_MODE)?;
            if previous.is_none() || previous == Some(AuthMode::Oidc) {
                return Ok(false);
            }
            settings::put(tx, &keys::AUTH_MODE, &Some(AuthMode::Oidc))?;
            sessions::delete_all(tx)?;
            let detail = json!({"mode": "oidc", "previous": mode_name(previous), "via": "sign-in"});
            audit::record(tx, now, &user, "settings.access", Some(&detail))?;
            Ok(true)
        })
        .await?;
    if !done {
        return Err(already_set());
    }
    state.auth().oidc_switch.clear();
    Ok(())
}

#[derive(Template)]
#[template(path = "settings_access.html")]
struct AccessBody<'a> {
    csrf: &'a str,
    public_url: String,
    is_proxy: bool,
    is_local: bool,
    is_oidc: bool,
    user_header: String,
    trusted_proxies: String,
    username: String,
    issuer: String,
    client_id: String,
    has_secret: bool,
    scopes: String,
    username_claim: String,
    groups_claim: String,
    allowed_users: String,
    allowed_groups: String,
    allow_any: bool,
    fallback: bool,
}

async fn access_page(State(state): State<AppState>, ident: Identity) -> Result<Response, WebError> {
    let csrf = auth::csrf_token(&state, &ident).await?;
    let body = state
        .db()
        .read(|c| -> Result<AccessBody<'static>, StoreError> {
            let mode = settings::get_strict(c, &keys::AUTH_MODE)?;
            Ok(AccessBody {
                csrf: "",
                public_url: settings::get_strict(c, &keys::PUBLIC_URL)?.unwrap_or_default(),
                is_proxy: mode == Some(AuthMode::Proxy),
                is_local: mode == Some(AuthMode::Local),
                is_oidc: mode == Some(AuthMode::Oidc),
                user_header: settings::get_strict(c, &keys::AUTH_USER_HEADER)?,
                trusted_proxies: settings::get_strict(c, &keys::TRUSTED_PROXIES)?.join("\n"),
                username: settings::get_strict(c, &keys::LOCAL_USER)?,
                issuer: settings::get_strict(c, &keys::OIDC_ISSUER)?.unwrap_or_default(),
                client_id: settings::get_strict(c, &keys::OIDC_CLIENT_ID)?,
                has_secret: !settings::get_strict(c, &keys::OIDC_CLIENT_SECRET)?.is_empty(),
                scopes: settings::get_strict(c, &keys::OIDC_SCOPES)?,
                username_claim: settings::get_strict(c, &keys::OIDC_USERNAME_CLAIM)?,
                groups_claim: settings::get_strict(c, &keys::OIDC_GROUPS_CLAIM)?,
                allowed_users: settings::get_strict(c, &keys::OIDC_ALLOWED_USERS)?.join("\n"),
                allowed_groups: settings::get_strict(c, &keys::OIDC_ALLOWED_GROUPS)?.join("\n"),
                allow_any: settings::get_strict(c, &keys::OIDC_ALLOW_ANY)?,
                fallback: settings::get_strict(c, &keys::OIDC_LOCAL_FALLBACK)?,
            })
        })
        .await?;
    let html = AccessBody { csrf: &csrf, ..body }
        .render()
        .map_err(|e| WebError::Internal(format!("template: {e}")))?;
    super::tab_page(&state, &ident, super::Tab::Access, html).await
}

async fn access_post(
    State(state): State<AppState>,
    ident: Identity,
    parts: Parts,
    Form(f): Form<AccessForm>,
) -> Result<Response, WebError> {
    auth::check_unsafe(&state, &parts, Subject::Identity(&ident), Some(&f.csrf)).await?;
    match save_access(&state, &ident, f, &parts).await? {
        Saved::Stay => Ok(Redirect::to("/settings/access").into_response()),
        Saved::SignIn => Ok(Redirect::to("/auth/oidc/start?switch=1").into_response()),
        Saved::Relogin => {
            let clear = auth::sign_out_cookie(net::is_https(&parts.headers));
            Ok(([(header::SET_COOKIE, clear)], Redirect::to("/login")).into_response())
        }
    }
}
