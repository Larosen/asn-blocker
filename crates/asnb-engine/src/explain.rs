//! Why an address gets what it gets (D-2.7). It is not a second computation: the decision is read from the final
//! ranges and the exempt networks of [`evaluate`](crate::evaluate::evaluate), and the matches are the contributions
//! that contain the address, so Check IP agrees with the run by construction.

use std::net::IpAddr;

use asnb_net::{IpNet, containing, unmap};
use asnb_store::policies::{Effect, Policy};

use crate::evaluate::{Contribution, Drop, Evaluation, Kind, status_of};
use crate::inputs::Inputs;
use asnb_store::policies::Block;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Ban,
    Captcha,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    pub policy: Policy,
    /// The network (or `AS{n} on the list`) through which the policy covers the address.
    pub via: String,
    pub wins: bool,
    /// Set when the policy's network containing the address does not count.
    pub dropped: Option<Drop>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Explanation {
    pub ip: IpAddr,
    /// `None`: nothing applies.
    pub decision: Option<Decision>,
    /// Allowed for reasons that no policy names: non-public ranges and SSH sessions.
    pub implicit: Vec<String>,
    /// By precedence (allow, cap, ban, captcha), locked first.
    pub matches: Vec<Match>,
    pub problems: Vec<String>,
    /// A ban that became a captcha because a "at most captcha" policy covers the address.
    pub capped: bool,
}

fn rank(e: Effect) -> u8 {
    e.rank()
}

/// The first of the contribution's networks that contains `ip`, among the kept ones first, then the dropped ones.
fn find(c: &Contribution, ip: IpAddr) -> Option<(IpNet, Option<Drop>)> {
    if let Some(n) = containing(&c.nets, ip).first() {
        return Some((**n, None));
    }
    c.dropped
        .iter()
        .find(|(n, _)| !containing(std::slice::from_ref(n), ip).is_empty())
        .map(|(n, d)| (*n, Some(*d)))
}

pub fn explain(i: &Inputs, e: &Evaluation, ip: IpAddr) -> Explanation {
    let ip = unmap(ip);
    let exempt: Vec<IpNet> = e.exempt.iter().filter_map(|(n, _)| n.parse().ok()).collect();
    let decision = if !containing(&exempt, ip).is_empty() {
        Some(Decision::Allow)
    } else {
        status_of(ip, &e.ranges).map(|b| match b {
            Block::Ban => Decision::Ban,
            Block::Captcha => Decision::Captcha,
        })
    };
    let mut implicit = Vec::new();
    for c in &e.contributions {
        let covers = !containing(&c.nets, ip).is_empty();
        if covers && (c.kind == Kind::NonPublic || (c.kind == Kind::Guard && c.policy_id.is_none())) {
            implicit.push(c.label.clone());
        }
    }

    let mut matches: Vec<Match> = Vec::new();
    for p in i.policies.iter().filter(|p| p.expires_at.is_none_or(|t| t > i.now)) {
        let mut hit: Option<(String, Option<Drop>)> = None;
        for c in e.contributions.iter().filter(|c| c.policy_id == Some(p.id)) {
            let Some((net, dropped)) = find(c, ip) else { continue };
            let via = match c.kind {
                Kind::Spamhaus => format!("{} on the list", c.label),
                _ if matches!(
                    p.source,
                    asnb_store::policies::Source::Cidr | asnb_store::policies::Source::Ip
                ) =>
                {
                    p.value.clone()
                }
                _ => net.to_string(),
            };
            // a network that counts beats one that was dropped
            if hit.as_ref().is_none_or(|(_, d)| d.is_some() && dropped.is_none()) {
                hit = Some((via, dropped));
            }
        }
        if let Some((via, dropped)) = hit {
            matches.push(Match {
                policy: p.clone(),
                via,
                wins: false,
                dropped,
            });
        }
    }
    // a dropped match decides nothing, except a ban that is shown as captcha
    let counts = |m: &Match| matches!(m.dropped, None | Some(Drop::CappedToCaptcha));
    let winner = match decision {
        Some(Decision::Allow) => matches
            .iter()
            .enumerate()
            .filter(|(_, m)| m.policy.effect == Effect::Allow && counts(m))
            .min_by_key(|(_, m)| !m.policy.locked)
            .map(|(k, _)| k),
        Some(Decision::Ban | Decision::Captcha) => {
            let mut best: Option<usize> = None;
            for (k, m) in matches.iter().enumerate() {
                if matches!(m.policy.effect, Effect::Ban | Effect::Captcha)
                    && counts(m)
                    && best.is_none_or(|b| rank(m.policy.effect) > rank(matches[b].policy.effect))
                {
                    best = Some(k);
                }
            }
            best
        }
        None => None,
    };
    if let Some(k) = winner {
        matches[k].wins = true;
    }
    matches.sort_by_key(|m| (std::cmp::Reverse(rank(m.policy.effect)), !m.policy.locked));
    let has = |eff: Effect| matches.iter().any(|m| m.policy.effect == eff && counts(m));
    let capped = decision == Some(Decision::Captcha) && has(Effect::Ban) && has(Effect::Cap);
    Explanation {
        ip,
        decision,
        implicit,
        matches,
        problems: i.problems.clone(),
        capped,
    }
}
