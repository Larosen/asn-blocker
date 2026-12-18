//! The preview for the apply bar: the desired state from cached data against the last applied state (D-1.10).

use std::collections::{BTreeMap, BTreeSet};

use asnb_store::policies::{Filter, count};
use asnb_store::runs;
use asnb_store::settings::{self, VpnMode, keys};

use crate::engine::Engine;
use crate::error::EngineError;
use crate::evaluate::evaluate;
use crate::gather::gather;
use crate::inputs::Session;
use crate::lookup::Mode;
use crate::run::{Safety, rules_exist, texts};

/// A cached preview is recomputed after this long: the cached lists it was computed from (VPN servers) expire.
pub(crate) const MAX_AGE: f64 = 3600.0;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub total: usize,
    pub add: usize,
    pub remove: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    /// The configuration revision it was computed for.
    pub rev: i64,
    pub ban: Counts,
    pub captcha: Counts,
    /// Why an apply would stop (the sanity check, report-only).
    pub would_stop: Vec<String>,
}

/// Everything besides the clock that the result depends on.
#[derive(Debug, Clone, PartialEq)]
struct Key {
    rev: i64,
    routes_updated: Option<f64>,
    last_apply: Option<i64>,
    sessions: Vec<Session>,
    active_policies: u64,
    safety: Safety,
    // settings that evaluation reads and that do not bump the revision
    include_ipv6: bool,
    vpn_modes: BTreeMap<String, VpnMode>,
}

pub(crate) struct PreviewEntry {
    key: Key,
    at: f64,
    preview: Preview,
}

fn counts(desired: &[String], applied: &[String]) -> Counts {
    let want: BTreeSet<&String> = desired.iter().collect();
    let have: BTreeSet<&String> = applied.iter().collect();
    Counts {
        total: want.len(),
        add: want.difference(&have).count(),
        remove: have.difference(&want).count(),
    }
}

impl Engine {
    /// Never writes to CrowdSec and never asks it: the comparison is with the local applied state. The result is
    /// reused while the configuration, the routing table, the SSH sessions, the last apply and the set of active
    /// rules are the same and the cached data is still young.
    pub async fn preview(&self) -> Result<Preview, EngineError> {
        let mut slot = self.inner.preview.lock().await;
        let now = self.inner.env.now();
        let sessions = self.inner.env.sessions();
        let (rev, routes_updated, last_apply, active_policies, safety, include_ipv6, vpn_modes) = self
            .inner
            .db
            .read(move |c| {
                let f = Filter {
                    active_at: Some(now),
                    ..Filter::default()
                };
                Ok((
                    settings::get(c, &keys::CONFIG_REV)?,
                    settings::get(c, &keys::ROUTES_UPDATED)?,
                    runs::last_apply(c, true)?.map(|r| r.id),
                    count(c, &f)?,
                    Safety::load(c)?,
                    settings::get(c, &keys::INCLUDE_IPV6)?,
                    settings::get(c, &keys::VPN_MODES)?,
                ))
            })
            .await?;
        let key = Key {
            rev,
            routes_updated,
            last_apply,
            sessions,
            active_policies,
            safety: safety.clone(),
            include_ipv6,
            vpn_modes,
        };
        if let Some(e) = slot.as_ref()
            && e.key == key
            && now - e.at < MAX_AGE
        {
            return Ok(e.preview.clone());
        }
        let inputs = gather(&self.parts(), Mode::Cached).await?;
        let eval = evaluate(&inputs, &mut |_| {})?;
        let desired = runs::Ranges {
            ban: texts(&eval.ranges.ban),
            captcha: texts(&eval.ranges.captcha),
        };
        let exist = rules_exist(&inputs);
        let applied = self.inner.db.read(runs::applied).await?;
        let preview = Preview {
            rev,
            ban: counts(&desired.ban, &applied.ban),
            captcha: counts(&desired.captcha, &applied.captcha),
            would_stop: safety.check(&desired, &applied, exist, None),
        };
        *slot = Some(PreviewEntry {
            key,
            at: now,
            preview: preview.clone(),
        });
        Ok(preview)
    }
}
