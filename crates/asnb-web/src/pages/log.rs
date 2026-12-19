//! The Log page: the audit log with a filter by action and user, paging and a label for every action.

use askama::Template;
use asnb_net::clean;
use asnb_store::audit::{self, AuditRow};
use axum::Router;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;
use serde_json::Value;

use crate::auth::Identity;
use crate::shell::{NavItem, render_page};
use crate::util::utc_text;
use crate::{AppState, WebError};

const PAGE: u32 = 100;
const USERS: u32 = 200;
const DETAIL_LIMIT: usize = 200;

pub(super) fn routes() -> Router<AppState> {
    Router::new().route("/log", get(page))
}

macro_rules! actions {
    ($($variant:ident, $key:literal, $label:literal;)+) => {
        /// Every action that is written to the audit log. A new action needs a variant here: the test
        /// `log_labels_cover_every_action` reads the source files for `audit::record` calls.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Action {
            $($variant,)+
        }

        impl Action {
            pub const ALL: &'static [Action] = &[$(Action::$variant,)+];

            /// The stored text of the action.
            pub fn key(self) -> &'static str {
                match self {
                    $(Action::$variant => $key,)+
                }
            }

            /// The label shown to people.
            pub fn label(self) -> &'static str {
                match self {
                    $(Action::$variant => $label,)+
                }
            }

            pub fn parse(key: &str) -> Option<Action> {
                match key {
                    $($key => Some(Action::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

actions! {
    AccountPassword, "account.password", "Password changed";
    AsnDelete, "asn.delete", "Network rule removed";
    AsnExpired, "asn.expired", "Network rules expired";
    AsnPut, "asn.put", "Network rule saved";
    AttackersAuto, "attackers.auto", "Automatic rules added from attackers";
    AttackersAutoPut, "attackers.auto.put", "Automatic attacker rules changed";
    AttackersRefresh, "attackers.refresh", "Attackers refreshed";
    AuthReset, "auth.reset", "Sign-in reset on the command line";
    CrowdsecAdopt, "crowdsec.adopt", "Old CrowdSec decisions adopted";
    CrowdsecCleanup, "crowdsec.cleanup", "Decisions of other tools removed";
    CrowdsecPut, "crowdsec.put", "CrowdSec connection changed";
    DemoSeed, "demo.seed", "Demo data created";
    ExemptionAdd, "exemption.add", "Exemption added";
    ExemptionDelete, "exemption.delete", "Exemption removed";
    Import, "import", "Configuration imported";
    Login, "login", "Signed in";
    LoginDenied, "login.denied", "Sign-in refused";
    LoginFailed, "login.failed", "Sign-in failed";
    LoginLocked, "login.locked", "Sign-in locked after too many failures";
    Logout, "logout", "Signed out";
    Migrate, "migrate", "Database upgraded";
    NamesRefresh, "names.refresh", "AS names refreshed";
    NotifyPut, "notify.put", "Notifications changed";
    ProtectAdd, "protect.add", "Self-protection added";
    ProtectDelete, "protect.delete", "Self-protection removed";
    ProtectMode, "protect.mode", "Self-protection changed";
    ProxyNameLearned, "proxy.name_learned", "Proxy container name learned";
    ProxyTrust, "proxy.trust", "Proxy trusted";
    ProxyUntrust, "proxy.untrust", "Proxy no longer trusted";
    RoutingRefresh, "routing.refresh", "Routing table loaded on demand";
    RunApply, "run.apply", "Run started";
    SettingsAccess, "settings.access", "Sign-in settings changed";
    SettingsPut, "settings.put", "Settings changed";
    SetupAuth, "setup.auth", "Initial setup";
    SetupOidcPending, "setup.oidc_pending", "Initial setup waiting for the first OpenID Connect sign-in";
    VpnPut, "vpn.put", "VPN exemptions changed";
    WatchAdd, "watch.add", "Watched IP added";
    WatchDelete, "watch.delete", "Watched IP removed";
}

/// The label of a stored action, and whether the action is known. Unknown actions are shown cleaned and flagged.
pub fn label_of(key: &str) -> (String, bool) {
    match Action::parse(key) {
        Some(a) => (a.label().to_owned(), true),
        None => (clean(key, 60), false),
    }
}

fn secret_key(k: &str) -> bool {
    let k = k.to_lowercase();
    !k.ends_with("_set") && !k.ends_with("_changed") && ["secret", "password", "token"].iter().any(|s| k.contains(s))
}

/// `user:password@` in front of the host of a URL is replaced by `***@`; other text stays as it is.
fn hide_userinfo(s: &str) -> String {
    let Some((scheme, rest)) = s.split_once("://") else {
        return s.to_owned();
    };
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return s.to_owned();
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    match authority.rfind('@') {
        Some(at) => format!("{scheme}://***@{}{tail}", &authority[at + 1..]),
        None => s.to_owned(),
    }
}

/// The key of a notification URL: its path and query hold the secret.
fn url_secret_key(k: &str) -> bool {
    k.to_lowercase().contains("notify_url")
}

fn plain(v: &Value) -> String {
    match v {
        Value::String(s) => hide_userinfo(s),
        Value::Array(a) => a.iter().map(plain).collect::<Vec<_>>().join(","),
        Value::Null => "none".to_owned(),
        other => other.to_string(),
    }
}

fn pairs(o: &serde_json::Map<String, Value>) -> String {
    o.iter()
        .map(|(k, v)| {
            if secret_key(k) {
                format!("{k}=***")
            } else if url_secret_key(k) {
                match v {
                    Value::String(s) if !s.is_empty() => format!("{k}={}", super::settings::mask_secret_url(s)),
                    Value::String(_) | Value::Null => format!("{k}={}", plain(v)),
                    _ => format!("{k}=***"),
                }
            } else {
                format!("{k}={}", plain(v))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `proxy.name_learned` has three stored shapes: `{"ip", "name"}` (now), `{"<ip>": "<name>"}` (0.7.0) and
/// `{"names": ["<name>"]}` (older).
fn learned(v: &Value) -> Option<String> {
    let o = v.as_object()?;
    if let (Some(ip), Some(name)) = (
        o.get("ip").and_then(Value::as_str),
        o.get("name").and_then(Value::as_str),
    ) {
        return Some(format!("{ip} is now {name}"));
    }
    if let Some(names) = o.get("names").and_then(Value::as_array) {
        let names: Vec<&str> = names.iter().filter_map(Value::as_str).collect();
        return Some(names.join(", "));
    }
    let list: Vec<String> = o
        .iter()
        .filter_map(|(ip, name)| name.as_str().map(|n| format!("{ip} is now {n}")))
        .collect();
    (!list.is_empty() && list.len() == o.len()).then(|| list.join(", "))
}

/// The stored detail as one short line.
pub fn summary(action: Option<Action>, raw: &str) -> String {
    let text = match serde_json::from_str::<Value>(raw) {
        Ok(v) => {
            let special = (action == Some(Action::ProxyNameLearned))
                .then(|| learned(&v))
                .flatten();
            special.unwrap_or_else(|| match &v {
                Value::Array(items) => items
                    .iter()
                    .map(|x| match (x.get("asn"), x.get("action")) {
                        (Some(a), Some(act)) => format!("AS{} {}", plain(a), plain(act)),
                        _ => x.as_object().map_or_else(|| plain(x), pairs),
                    })
                    .collect::<Vec<_>>()
                    .join(", "),
                Value::Object(o) => pairs(o),
                other => plain(other),
            })
        }
        Err(_) => hide_userinfo(raw),
    };
    clean(&text, DETAIL_LIMIT)
}

struct Row {
    time: String,
    user: String,
    label: String,
    known: bool,
    detail: String,
}

fn row(r: &AuditRow) -> Row {
    let action = Action::parse(&r.action);
    let (label, known) = label_of(&r.action);
    Row {
        time: utc_text(r.ts),
        user: clean(&r.user, 200),
        label,
        known,
        detail: r.detail.as_deref().map(|d| summary(action, d)).unwrap_or_default(),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Q {
    action: String,
    user: String,
    before: Option<i64>,
}

struct Option2 {
    value: String,
    text: String,
    selected: bool,
}

#[derive(Template)]
#[template(path = "log_rows.html")]
struct Rows {
    rows: Vec<Row>,
    filtered: bool,
    /// The query of the "Older entries" link, when there are more.
    older: Option<String>,
}

#[derive(Template)]
#[template(path = "log.html")]
struct LogPage {
    actions: Vec<Option2>,
    users: Vec<Option2>,
    rows: String,
}

fn render<T: Template>(t: &T) -> Result<String, WebError> {
    t.render().map_err(|e| WebError::Internal(format!("template: {e}")))
}

fn encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

async fn page(
    State(state): State<AppState>,
    ident: Identity,
    headers: HeaderMap,
    Query(q): Query<Q>,
) -> Result<Response, WebError> {
    let (action, user) = (q.action.trim().to_owned(), q.user.trim().to_owned());
    let (a, u, before) = (action.clone(), user.clone(), q.before);
    let (found, users) = state
        .db()
        .read(move |c| {
            let found = audit::search(
                c,
                PAGE + 1,
                before,
                Some(a.as_str()).filter(|s| !s.is_empty()),
                Some(u.as_str()).filter(|s| !s.is_empty()),
            )?;
            Ok((found, audit::users(c, USERS)?))
        })
        .await?;
    let more = found.len() > PAGE as usize;
    let shown = &found[..found.len().min(PAGE as usize)];
    let older = shown
        .last()
        .filter(|_| more)
        .map(|last| format!("action={}&user={}&before={}", encode(&action), encode(&user), last.id));
    let rows = render(&Rows {
        rows: shown.iter().map(row).collect(),
        filtered: !action.is_empty() || !user.is_empty(),
        older,
    })?;
    if headers.get("hx-request").is_some_and(|v| v == "true") {
        return Ok(Html(rows).into_response());
    }
    let actions = Action::ALL
        .iter()
        .map(|a| Option2 {
            value: a.key().to_owned(),
            text: a.label().to_owned(),
            selected: a.key() == action,
        })
        .collect();
    let users = users
        .into_iter()
        .map(|u| Option2 {
            selected: u == user,
            text: clean(&u, 200),
            value: u,
        })
        .collect();
    let body = render(&LogPage { actions, users, rows })?;
    render_page(&state, &ident, "Log", NavItem::Log, body).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_labels_cover_every_action() {
        // Keys and labels are unique, and every key parses back to its own variant.
        let mut keys = std::collections::HashSet::new();
        let mut labels = std::collections::HashSet::new();
        for a in Action::ALL {
            assert!(keys.insert(a.key()), "{} twice", a.key());
            assert!(labels.insert(a.label()), "{} twice", a.label());
            assert_eq!(Action::parse(a.key()), Some(*a));
            assert!(!a.label().is_empty() && !a.label().contains('.'), "{}", a.key());
        }
        // Unknown actions get a generic label and a warning flag.
        assert_eq!(label_of("x.y"), ("x.y".to_owned(), false));
        assert!(label_of("asn.put").1);

        // Every action that the sources write has a variant: read the `audit::record(` and `audit_row(` calls.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = Vec::new();
        collect(&root, &mut files);
        assert!(files.len() > 20, "found only {} source files", files.len());
        let mut seen = 0;
        for f in files {
            let Ok(text) = std::fs::read_to_string(&f) else {
                continue;
            };
            for call in ["audit::record(", "audit_row("] {
                for (at, _) in text.match_indices(call) {
                    let window: String = text[at + call.len()..].chars().take(300).collect();
                    // The first dotted or known single word literal is the action; users are plain words.
                    let Some(action) = literals(&window)
                        .into_iter()
                        .find(|l| l.contains('.') || ["login", "logout", "import", "migrate"].contains(&l.as_str()))
                    else {
                        continue;
                    };
                    seen += 1;
                    assert!(
                        Action::parse(&action).is_some(),
                        "{} writes the action {action}, which has no label in pages/log.rs",
                        f.display()
                    );
                }
            }
        }
        assert!(seen > 15, "found only {seen} audit calls");
    }

    fn collect(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for e in entries.flatten() {
            let p = e.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if p.is_dir() {
                if name != "target" && name != "tests" {
                    collect(&p, out);
                }
            } else if p.extension().is_some_and(|x| x == "rs") && name != "log.rs" {
                out.push(p);
            }
        }
    }

    /// The text literals of `s` that look like action keys: lower-case words with dots or underscores.
    fn literals(s: &str) -> Vec<String> {
        s.split('"')
            .skip(1)
            .step_by(2)
            .filter(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_lowercase() || b == b'.' || b == b'_'))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn learned_names_have_three_shapes() {
        let a = Some(Action::ProxyNameLearned);
        assert_eq!(
            summary(a, r#"{"ip":"192.0.2.9","name":"gerbil"}"#),
            "192.0.2.9 is now gerbil"
        );
        assert_eq!(summary(a, r#"{ "192.0.2.9": "gerbil" }"#), "192.0.2.9 is now gerbil");
        assert_eq!(summary(a, r#"{"names": ["gerbil", "traefik"]}"#), "gerbil, traefik");
        assert_eq!(
            summary(Some(Action::AsnPut), r#"[{"asn":64500,"action":"ban"}]"#),
            "AS64500 ban"
        );
        assert_eq!(
            summary(Some(Action::NotifyPut), r#"{"client_secret":"x","token_set":true}"#),
            "client_secret=*** token_set=true"
        );
        assert_eq!(summary(None, "not json"), "not json");
        assert_eq!(
            summary(
                Some(Action::CrowdsecPut),
                r#"{"url":"http://bouncer:s3cret@lapi:8080/v1","machine":"m"}"#
            ),
            "machine=m url=http://***@lapi:8080/v1"
        );
        assert_eq!(
            summary(
                Some(Action::SettingsPut),
                r#"{"notify_url":"https://ntfy.example/topic-secret?x=1"}"#
            ),
            "notify_url=https://ntfy.example/***"
        );
        assert_eq!(
            summary(Some(Action::SettingsPut), r#"{"notify_url":"not a url"}"#),
            "notify_url=***"
        );
    }
}
