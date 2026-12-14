//! Self-protection: the addresses of active SSH sessions, and protecting an address (and its ASNs) in one
//! transaction. The protected addresses and ASNs themselves live in the store (`protection`).

pub mod logind;
pub mod utmp;

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::Path;

use asnb_net::{IpNet, is_global_addr, unmap};
use asnb_store::asn_names;
use asnb_store::audit;
use asnb_store::policies::protection::{self, ProtectMode, Protected as Target};
use asnb_store::policies::rules;
use asnb_store::runs;
use serde::Serialize;

use crate::env::Env;
use crate::error::EngineError;
use crate::evaluate::{Ranges, status_of};
use crate::gather::Parts;
use crate::inputs::Session;
use crate::lookup::Mode;

/// At most this much of a session file is read.
pub(crate) const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// At most this many sessions are kept.
pub(crate) const MAX_SESSIONS: usize = 256;
/// User and line texts are cut to this many characters.
pub(crate) const MAX_TEXT: usize = 64;

/// User and line names are outside text: control characters out, length capped.
pub(crate) fn outside_text(s: &str) -> String {
    asnb_net::clean(s, MAX_TEXT)
}

/// The first [`MAX_FILE_BYTES`] of a file; the rest is ignored with a warning.
pub(crate) fn read_capped(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        bytes.truncate(usize::try_from(MAX_FILE_BYTES).unwrap_or(usize::MAX));
        tracing::warn!(
            "{}: larger than {MAX_FILE_BYTES} bytes, the rest is ignored",
            path.display()
        );
    }
    Ok(bytes)
}

/// Active remote sessions from utmp and logind, and a status: `ok` (at least one source was read), `not mounted` or
/// `not readable: …`. The same address on the same line from both sources counts once.
pub fn sessions(env: &Env) -> (Vec<Session>, String) {
    let (mut found, mut errors, mut read) = (Vec::new(), Vec::new(), false);
    // Docker creates an empty directory when the host has no utmp: that counts as not mounted
    if env.utmp_path().is_file() {
        match read_capped(env.utmp_path()) {
            Ok(bytes) => {
                found.extend(utmp::parse(&bytes));
                read = true;
            }
            Err(e) => errors.push(format!("utmp: {e}")),
        }
    }
    if env.sessions_path().is_dir() {
        match logind::parse_dir(env.sessions_path()) {
            Ok(s) => {
                found.extend(s);
                read = true;
            }
            Err(e) => errors.push(format!("logind: {e}")),
        }
    }
    let mut out: Vec<Session> = Vec::new();
    let mut seen = HashSet::new();
    for s in found {
        if out.len() == MAX_SESSIONS {
            tracing::warn!("more than {MAX_SESSIONS} SSH sessions, the rest is ignored");
            break;
        }
        if seen.insert((s.ip, s.line.clone())) {
            out.push(s);
        }
    }
    if read {
        (out, "ok".to_owned())
    } else if errors.is_empty() {
        (Vec::new(), "not mounted".to_owned())
    } else {
        (Vec::new(), format!("not readable: {}", errors.join("; ")))
    }
}

/// What [`protect_ip`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    pub ip: IpAddr,
    /// The ASNs now protected through this address, with their names (empty if unknown).
    pub asns: Vec<(u32, String)>,
    /// ASNs whose block rules were deleted (`Exempt`).
    pub removed: Vec<u32>,
    /// ASNs whose bans became captchas (`Captcha`).
    pub downgraded: Vec<u32>,
}

/// Protects `ip` and, with `with_asn`, each origin ASN in that mode (note `"<note> (<ip>)"`), and applies it to the
/// existing rules. The origin lookup comes first, so a failing lookup saves nothing; the address, the ASN
/// protections, the rule changes and the audit row (`protect.add`) are one transaction. An empty `note` becomes
/// `"by <user>"`.
pub async fn protect_ip(
    parts: &Parts,
    ip: IpAddr,
    note: &str,
    with_asn: Option<ProtectMode>,
    user: &str,
) -> Result<Protected, EngineError> {
    let ip = unmap(ip);
    let mut origins = Vec::new();
    if with_asn.is_some() {
        if !is_global_addr(ip) {
            return Err(EngineError::NotGlobal(ip));
        }
        origins = parts.lookup.ip_info(ip, Mode::Cached).await?.asns;
        origins.sort_unstable();
        origins.dedup();
    }
    let note = if note.is_empty() {
        format!("by {user}")
    } else {
        note.to_owned()
    };
    let (user, now) = (user.to_owned(), parts.env.now());
    let origins_tx = origins.clone();
    let (removed, downgraded, names) = parts
        .db
        .write(move |tx| {
            let mut changed = protection::add_quiet(tx, &Target::Ip(ip), &note, ProtectMode::Exempt, now)?;
            let (mut removed, mut downgraded) = (Vec::new(), Vec::new());
            if let Some(mode) = with_asn {
                let asn_note = format!("{note} ({ip})");
                for a in &origins_tx {
                    changed |= protection::add_quiet(tx, &Target::Asn(*a), &asn_note, mode, now)?;
                }
                let touched = rules::apply_protection_quiet(tx, &origins_tx, mode, now)?;
                changed |= !touched.is_empty();
                match mode {
                    ProtectMode::Exempt => removed = touched,
                    ProtectMode::Captcha => downgraded = touched,
                }
            }
            if changed {
                asnb_store::settings::bump_rev(tx)?;
            }
            let detail = serde_json::json!({
                "ip": ip.to_string(),
                "asns": origins_tx,
                "asn_mode": with_asn.filter(|_| !origins_tx.is_empty()).map(ProtectMode::as_str),
            });
            audit::record(tx, now, &user, "protect.add", Some(&detail))?;
            Ok((removed, downgraded, asn_names::infos(tx, &origins_tx)?))
        })
        .await?;
    let asns = origins
        .into_iter()
        .map(|a| (a, names.get(&a).map(|n| n.name.clone()).unwrap_or_default()))
        .collect();
    Ok(Protected {
        ip,
        asns,
        removed,
        downgraded,
    })
}

/// `GET /api/protect` (D-7.2).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProtectView {
    /// Status of the session sources.
    pub utmp: String,
    pub sessions: Vec<SessionView>,
    pub protected: Vec<ProtectedRow>,
    /// The browser's address if it is public.
    pub client_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionView {
    pub ip: IpAddr,
    pub user: String,
    pub line: String,
    pub since: i64,
    /// `ban` or `captcha` in the last applied state; `null` if the address is not blocked.
    pub status: Option<&'static str>,
    pub asns: Vec<SessionAsn>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionAsn {
    pub asn: u32,
    pub name: String,
    /// `exempt`, `captcha` or `null`.
    pub protected: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProtectedRow {
    /// `ip` or `asn`.
    pub kind: &'static str,
    pub value: String,
    pub note: String,
    pub created: f64,
    pub mode: &'static str,
    /// Only for ASNs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

fn nets(v: &[String]) -> Vec<IpNet> {
    v.iter().filter_map(|s| s.parse().ok()).collect()
}

/// The protection list and the active SSH sessions with their blocking status in the last applied state. An origin
/// lookup that fails leaves that session's `asns` empty.
pub async fn protect_overview(parts: &Parts, client_ip: Option<IpAddr>) -> Result<ProtectView, EngineError> {
    // `Env::sessions` so that a manual environment's sessions show; the status is that of the files
    let (found, utmp) = (parts.env.sessions(), sessions(&parts.env).1);
    let (rows, applied) = parts.db.read(|c| Ok((protection::list(c)?, runs::applied(c)?))).await?;
    let applied = Ranges {
        ban: nets(&applied.ban),
        captcha: nets(&applied.captcha),
    };
    let modes: BTreeMap<u32, ProtectMode> = rows
        .iter()
        .filter_map(|r| match r.target {
            Target::Asn(a) => Some((a, r.mode)),
            Target::Ip(_) => None,
        })
        .collect();
    let mut origins: Vec<Vec<u32>> = Vec::new();
    for s in &found {
        origins.push(
            parts
                .lookup
                .ip_info(s.ip, Mode::Cached)
                .await
                .map_or_else(|_| Vec::new(), |i| i.asns),
        );
    }
    let wanted: Vec<u32> = origins.iter().flatten().copied().chain(modes.keys().copied()).collect();
    let names = parts.db.read(move |c| asn_names::infos(c, &wanted)).await?;
    let name = |a: u32| names.get(&a).map(|n| n.name.clone()).unwrap_or_default();
    let sessions = found
        .into_iter()
        .zip(origins)
        .map(|(s, asns)| SessionView {
            status: status_of(s.ip, &applied).map(|b| b.as_str()),
            asns: asns
                .into_iter()
                .map(|a| SessionAsn {
                    asn: a,
                    name: name(a),
                    protected: modes.get(&a).map(|m| m.as_str()),
                })
                .collect(),
            ip: s.ip,
            user: s.user,
            line: s.line,
            since: s.since,
        })
        .collect();
    let protected = rows
        .into_iter()
        .map(|r| match r.target {
            Target::Ip(ip) => ProtectedRow {
                kind: "ip",
                value: ip.to_string(),
                note: r.note,
                created: r.created,
                mode: r.mode.as_str(),
                name: None,
            },
            Target::Asn(a) => ProtectedRow {
                kind: "asn",
                value: a.to_string(),
                note: r.note,
                created: r.created,
                mode: r.mode.as_str(),
                name: Some(name(a)),
            },
        })
        .collect();
    Ok(ProtectView {
        utmp,
        sessions,
        protected,
        client_ip: client_ip.map(unmap).filter(|ip| is_global_addr(*ip)),
    })
}
