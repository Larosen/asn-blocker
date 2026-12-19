//! The desired state: from the active policies and the data in [`Inputs`] to the ranges CrowdSec gets (D-2.4). Pure:
//! no I/O, no clock. Besides the ranges it records, per policy, which networks it added or removed and why
//! ([`Contribution`]), so that Check IP can explain an address from the same computation.
//!
//! Per address the strongest effect wins: allow (never blocked) > cap (at most captcha) > ban > captcha.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use asnb_net::{IpNet, collapse, parse_lenient, subtract, unmap, v4_addresses};
use asnb_store::policies::{Block, Effect, Policy, Source, lists};
use asnb_store::settings::VpnMode;

use crate::error::EvalError;
use crate::inputs::Inputs;

/// Never blocked, whatever a source says: private, loopback, link-local, CGNAT, documentation, multicast, reserved.
pub const NON_PUBLIC: [&str; 19] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/3",
    "::/8",
    "100::/64",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Far more exempted VPN space than any real provider has means a broken or manipulated list. IPv4 in addresses, IPv6
/// in /64 networks.
const MAX_VPN_EXEMPT: u128 = 1 << 24;

/// The ranges of a run: disjoint, each collapsed (IPv4 ascending, then IPv6 ascending).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ranges {
    pub ban: Vec<IpNet>,
    pub captcha: Vec<IpNet>,
}

/// `ban`, `captcha` or nothing for an address (as written or, for IPv4-mapped IPv6, unmapped).
pub fn status_of(ip: IpAddr, ranges: &Ranges) -> Option<Block> {
    [(Block::Ban, &ranges.ban), (Block::Captcha, &ranges.captcha)]
        .into_iter()
        .find(|(_, nets)| !asnb_net::containing(nets, ip).is_empty())
        .map(|(b, _)| b)
}

/// What a contribution is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    AsnRule,
    Spamhaus,
    CidrRule,
    ExemptAsn,
    Manual,
    /// A locked network exemption.
    SelfProtection,
    Vpn,
    NonPublic,
    /// A protected address or an SSH session.
    Guard,
    ProtectedAsn,
    CappedAsn,
}

/// Why networks of a contribution do not count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drop {
    /// Shorter than any real announcement (/8 IPv4, /16 IPv6).
    Implausible,
    /// An IPv6 prefix while IPv6 is off.
    Ipv6Off,
    /// The rule's ASN is protected.
    ProtectedAsn,
    /// A ban inside a network that is protected against bans: it is a captcha. Still decides the address.
    CappedToCaptcha,
}

/// What one policy (or implicit rule) put into the computation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contribution {
    /// `None` for what no policy stands behind (non-public ranges, SSH sessions).
    pub policy_id: Option<i64>,
    pub kind: Kind,
    /// What the networks became: a ban rule of a capped ASN is a captcha.
    pub effect: Effect,
    pub label: String,
    pub nets: Vec<IpNet>,
    pub dropped: Vec<(IpNet, Drop)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    pub ranges: Ranges,
    /// Every exempt network with its label, uncollapsed (duplicates possible).
    pub exempt: Vec<(String, String)>,
    pub contributions: Vec<Contribution>,
    /// Addresses that must never be blocked, with their labels.
    pub guard: Vec<(IpNet, String)>,
    /// Everything that must stay out of the ranges: the guard, protected networks and non-public space.
    pub protected: Vec<(IpNet, String)>,
}

struct Rule {
    name: String,
    action: Block,
    policy_id: i64,
    spamhaus: bool,
}

fn effect_of(b: Block) -> Effect {
    Effect::from(b)
}

fn thousands(n: u128) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (k, c) in digits.chars().enumerate() {
        if k > 0 && (digits.len() - k).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn non_public() -> Vec<IpNet> {
    parse_lenient(NON_PUBLIC)
}

/// No real ASN announces prefixes shorter than /8 (IPv4) or /16 (IPv6); from a broken or poisoned source they would
/// block (or, as exemption, unblock) huge parts of the internet.
fn plausible(nets: Vec<IpNet>, what: &str, log: &mut dyn FnMut(String)) -> (Vec<IpNet>, Vec<(IpNet, Drop)>) {
    let min = |n: &IpNet| if n.addr().is_ipv4() { 8 } else { 16 };
    let (keep, huge): (Vec<IpNet>, Vec<IpNet>) = nets.into_iter().partition(|n| n.prefix_len() >= min(n));
    if !huge.is_empty() {
        let shown: Vec<String> = huge.iter().take(5).map(ToString::to_string).collect();
        log(format!(
            "  WARNING {what}: ignored implausibly large prefixes {}",
            shown.join(", ")
        ));
    }
    (keep, huge.into_iter().map(|n| (n, Drop::Implausible)).collect())
}

/// The networks of a VPN country: each server as a host, or widened to its /24 (/64).
fn vpn_nets(ips: &[String], widen: bool) -> Vec<IpNet> {
    ips.iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .filter_map(|a| {
            let plen = match (widen, a) {
                (false, _) => {
                    if a.is_ipv4() {
                        32
                    } else {
                        128
                    }
                }
                (true, IpAddr::V4(_)) => 24,
                (true, IpAddr::V6(_)) => 64,
            };
            IpNet::new(a, plen).ok().map(|n| n.trunc())
        })
        .collect()
}

/// The VPN exemptions must not cover implausibly much space.
fn check_vpn_space(nets: Vec<IpNet>) -> Result<(), EvalError> {
    let nets = collapse(nets);
    let v6: u128 = nets
        .iter()
        .filter_map(|n| match n {
            IpNet::V6(n) => Some(1u128 << 64u32.saturating_sub(u32::from(n.prefix_len()))),
            IpNet::V4(_) => None,
        })
        .fold(0, u128::saturating_add);
    for (size, unit) in [
        (u128::from(v4_addresses(&nets)), "IPv4 addresses"),
        (v6, "IPv6 /64 networks"),
    ] {
        if size > MAX_VPN_EXEMPT {
            return Err(EvalError::VpnSpace(format!(
                "VPN exemptions would cover {} {unit} (limit {}) – a server list looks broken or manipulated; \
                 run stopped, CrowdSec unchanged",
                thousands(size),
                thousands(MAX_VPN_EXEMPT)
            )));
        }
    }
    Ok(())
}

/// `ip` as a host network, IPv4-mapped IPv6 as the IPv4 address it stands for.
fn canonical(value: &str) -> Option<IpNet> {
    let a: IpAddr = value.split('/').next()?.trim().parse().ok()?;
    Some(IpNet::from(unmap(a)))
}

fn with_note(base: &str, p: &Policy) -> String {
    if p.note.is_empty() {
        base.to_owned()
    } else {
        format!("{base}: {}", p.note)
    }
}

/// Gathering reported this ASN as not loaded (the explain case).
fn named(i: &Inputs, asn: u32) -> bool {
    let prefix = format!("AS{asn}:");
    i.problems.iter().any(|t| t.starts_with(&prefix))
}

fn show(n: &IpNet) -> String {
    if n.prefix_len() == n.max_prefix_len() {
        n.addr().to_string()
    } else {
        n.to_string()
    }
}

/// A set subtraction, `source` minus `exempt`.
pub type Subtract = dyn Fn(&[IpNet], &[IpNet]) -> Vec<IpNet>;

pub fn evaluate(i: &Inputs, log: &mut dyn FnMut(String)) -> Result<Evaluation, EvalError> {
    evaluate_with(i, log, &subtract)
}

/// [`evaluate`] with the subtraction as a parameter, so a test can show that a broken one aborts the run.
#[doc(hidden)]
#[allow(clippy::too_many_lines)]
pub fn evaluate_with(i: &Inputs, log: &mut dyn FnMut(String), sub: &Subtract) -> Result<Evaluation, EvalError> {
    let active: Vec<&Policy> = i
        .policies
        .iter()
        .filter(|p| p.expires_at.is_none_or(|t| t > i.now))
        .collect();
    let sel = |source: Source, effects: &[Effect], locked: bool| -> Vec<&Policy> {
        active
            .iter()
            .copied()
            .filter(|p| p.source == source && effects.contains(&p.effect) && p.locked == locked)
            .collect()
    };
    let asn_policies = |effects: &[Effect], locked: bool| -> Vec<(u32, &Policy)> {
        let mut v: Vec<(u32, &Policy)> = sel(Source::Asn, effects, locked)
            .into_iter()
            .filter_map(|p| p.value.trim().parse::<u32>().ok().map(|a| (a, p)))
            .collect();
        v.sort_by_key(|(a, _)| *a);
        v
    };
    let mut contributions: Vec<Contribution> = Vec::new();
    let mut exempt: Vec<(IpNet, String)> = Vec::new();
    fn add(c: &mut Vec<Contribution>, e: &mut Vec<(IpNet, String)>, x: Contribution) {
        if x.effect == Effect::Allow {
            e.extend(x.nets.iter().map(|n| (*n, x.label.clone())));
        }
        c.push(x);
    }

    log("Collecting exemptions".to_owned());
    // VPN: by provider, then country
    let mut vpn_sel: BTreeMap<&str, Vec<(&str, &Policy)>> = BTreeMap::new();
    for p in sel(Source::Vpn, &[Effect::Allow], false)
        .into_iter()
        .chain(sel(Source::Vpn, &[Effect::Allow], true))
    {
        let (provider, cc) = p.value.split_once(':').unwrap_or((&p.value, ""));
        vpn_sel.entry(provider).or_default().push((cc, p));
    }
    let mut vpn_all: Vec<IpNet> = Vec::new();
    for (provider, mut countries) in vpn_sel {
        countries.sort_by_key(|(cc, _)| *cc);
        let widen = i.vpn_modes.get(provider) == Some(&VpnMode::Net);
        for (cc, p) in countries {
            let Some((v, ips)) = i
                .vpn
                .get(provider)
                .and_then(|v| v.by_country.get(cc).map(|ips| (v, ips)))
            else {
                // missing: only allowed when gathering said so (explain)
                let known = asnb_sources::vpn::provider(provider);
                let name = known.map_or(provider, |k| k.name);
                if i.problems.iter().any(|t| t.contains(provider) || t.contains(name)) {
                    continue;
                }
                return Err(EvalError::NoPrefixes(if known.is_none() {
                    format!("Unknown VPN provider {provider} – remove it under VPN exemptions")
                } else {
                    format!(
                        "{name} {cc}: no server IPs found – the provider no longer lists this country; remove it under VPN exemptions"
                    )
                }));
            };
            let nets = vpn_nets(ips, widen);
            log(format!(
                "  {} {cc}: {} server IPs{}",
                v.name,
                ips.len(),
                if widen { " (as network)" } else { "" }
            ));
            vpn_all.extend(nets.iter().copied());
            add(
                &mut contributions,
                &mut exempt,
                Contribution {
                    policy_id: Some(p.id),
                    kind: Kind::Vpn,
                    effect: Effect::Allow,
                    label: format!("VPN {} {cc}", v.name),
                    nets,
                    dropped: Vec::new(),
                },
            );
        }
    }
    check_vpn_space(vpn_all)?;

    for (asn, p) in asn_policies(&[Effect::Allow], false) {
        let Some(pfx) = i.prefixes.get(&asn) else {
            if named(i, asn) {
                continue;
            }
            return Err(EvalError::NoPrefixes(format!("Exempt AS{asn}: no prefixes")));
        };
        if pfx.is_empty() {
            return Err(EvalError::NoPrefixes(format!("Exempt AS{asn}: no prefixes")));
        }
        let (nets, dropped) = plausible(
            parse_lenient(pfx.iter().map(String::as_str)),
            &format!("exempt AS{asn}"),
            log,
        );
        log(format!("  Exempt AS{asn}: {} prefixes", pfx.len()));
        add(
            &mut contributions,
            &mut exempt,
            Contribution {
                policy_id: Some(p.id),
                kind: Kind::ExemptAsn,
                effect: Effect::Allow,
                label: format!("Exempt AS{asn}"),
                nets,
                dropped,
            },
        );
    }
    for p in sel(Source::Cidr, &[Effect::Allow], false)
        .into_iter()
        .chain(sel(Source::Ip, &[Effect::Allow], false))
    {
        add(
            &mut contributions,
            &mut exempt,
            Contribution {
                policy_id: Some(p.id),
                kind: Kind::Manual,
                effect: Effect::Allow,
                label: with_note("Manual", p),
                nets: parse_lenient([p.value.as_str()]),
                dropped: Vec::new(),
            },
        );
    }
    // addresses that are never blocked, checked again at the end
    let mut protected: Vec<(IpNet, String)> = Vec::new();
    for p in sel(Source::Cidr, &[Effect::Allow], true) {
        let nets = parse_lenient([p.value.as_str()]);
        protected.extend(nets.iter().map(|n| (*n, with_note("Self-protection", p))));
        add(
            &mut contributions,
            &mut exempt,
            Contribution {
                policy_id: Some(p.id),
                kind: Kind::SelfProtection,
                effect: Effect::Allow,
                label: with_note("Self-protection", p),
                nets,
                dropped: Vec::new(),
            },
        );
    }
    let public_nets = non_public();
    add(
        &mut contributions,
        &mut exempt,
        Contribution {
            policy_id: None,
            kind: Kind::NonPublic,
            effect: Effect::Allow,
            label: "Non-public range".to_owned(),
            nets: public_nets.clone(),
            dropped: Vec::new(),
        },
    );

    let mut guard: Vec<(IpNet, String)> = Vec::new();
    let mut guard_policy: Vec<Option<i64>> = Vec::new();
    for p in sel(Source::Ip, &[Effect::Allow], true) {
        if let Some(n) = canonical(&p.value) {
            guard.push((n, with_note("Self-protection", p)));
            guard_policy.push(Some(p.id));
        }
    }
    for s in &i.sessions {
        let n = IpNet::from(unmap(s.ip));
        if !guard.iter().any(|(g, _)| *g == n) {
            guard.push((n, format!("SSH session {}@{}", s.user, s.line)));
            guard_policy.push(None);
        }
    }
    for ((n, label), policy_id) in guard.iter().zip(&guard_policy) {
        add(
            &mut contributions,
            &mut exempt,
            Contribution {
                policy_id: *policy_id,
                kind: Kind::Guard,
                effect: Effect::Allow,
                label: label.clone(),
                nets: vec![*n],
                dropped: Vec::new(),
            },
        );
    }
    protected.splice(0..0, guard.iter().cloned());

    // protected and capped ASNs
    let prot_asns = asn_policies(&[Effect::Allow], true);
    let mut capped_asns = asn_policies(&[Effect::Cap], true);
    capped_asns.extend(asn_policies(&[Effect::Cap], false));
    capped_asns.sort_by_key(|(a, _)| *a);
    let capped_set: BTreeSet<u32> = capped_asns.iter().map(|(a, _)| *a).collect();
    let prot_set: BTreeSet<u32> = prot_asns.iter().map(|(a, _)| *a).collect();
    let mut capped: Vec<IpNet> = Vec::new();
    let mut asn_nets: BTreeMap<u32, Vec<IpNet>> = BTreeMap::new();
    let both = prot_asns
        .iter()
        .filter(|(a, _)| !capped_set.contains(a))
        .map(|(a, p)| (*a, *p, false))
        .chain(capped_asns.iter().map(|(a, p)| (*a, *p, true)));
    for (asn, p, is_capped) in both {
        let Some(pfx) = i.prefixes.get(&asn) else {
            if named(i, asn) {
                continue;
            }
            return Err(EvalError::NoPrefixes(format!("Self-protection AS{asn}: no prefixes")));
        };
        if pfx.is_empty() {
            return Err(EvalError::NoPrefixes(format!("Self-protection AS{asn}: no prefixes")));
        }
        let (nets, dropped) = plausible(
            parse_lenient(pfx.iter().map(String::as_str)),
            &format!("protected AS{asn}"),
            log,
        );
        asn_nets.insert(asn, nets.clone());
        if is_capped {
            capped.extend(nets.iter().copied());
        } else {
            protected.extend(nets.iter().map(|n| (*n, format!("Self-protection AS{asn}"))));
        }
        add(
            &mut contributions,
            &mut exempt,
            Contribution {
                policy_id: Some(p.id),
                kind: if is_capped { Kind::CappedAsn } else { Kind::ProtectedAsn },
                effect: if is_capped { Effect::Cap } else { Effect::Allow },
                label: format!("Self-protection AS{asn}"),
                nets,
                dropped,
            },
        );
    }
    protected.extend(public_nets.iter().map(|n| (*n, "Non-public range".to_owned())));
    log(format!(
        "  Self-protection: {} IPs, {} ASNs never blocked, {} ASNs at most captcha",
        guard.len(),
        prot_asns.len(),
        capped_asns.len()
    ));

    log(format!(
        "Collecting ASN ranges – {}",
        if i.routing.fresh {
            format!(
                "local routing table ({} prefixes, {:.0} h old)",
                thousands(u128::try_from(i.routing.prefixes).unwrap_or(0)),
                (i.now - i.routing.updated.unwrap_or(i.now)) / 3600.0
            )
        } else {
            "from RIPEstat (no current local routing table)".to_owned()
        }
    ));
    let mut rules: BTreeMap<u32, Rule> = BTreeMap::new();
    for p in sel(Source::Asn, &[Effect::Ban], false)
        .into_iter()
        .chain(sel(Source::Asn, &[Effect::Captcha], false))
    {
        let Ok(asn) = p.value.trim().parse::<u32>() else {
            continue;
        };
        rules.insert(
            asn,
            Rule {
                name: p.name.clone(),
                action: if p.effect == Effect::Ban {
                    Block::Ban
                } else {
                    Block::Captcha
                },
                policy_id: p.id,
                spamhaus: false,
            },
        );
    }
    let list = active.iter().copied().find(|p| {
        p.source == Source::List && p.value == lists::SPAMHAUS && matches!(p.effect, Effect::Ban | Effect::Captcha)
    });
    let drop_effect = list.map(|p| {
        if p.effect == Effect::Ban {
            Block::Ban
        } else {
            Block::Captcha
        }
    });
    if let (Some(list), Some(effect), Some(drop)) = (list, drop_effect, &i.spamhaus) {
        let mut added = 0;
        for d in drop {
            if let std::collections::btree_map::Entry::Vacant(v) = rules.entry(d.asn) {
                v.insert(Rule {
                    name: d.name.clone(),
                    action: effect,
                    policy_id: list.id,
                    spamhaus: true,
                });
                added += 1;
            }
        }
        log(format!(
            "  Spamhaus ASN-DROP: {} ASNs, {added} of them additional",
            drop.len()
        ));
    }
    let kind_of = |r: &Rule| if r.spamhaus { Kind::Spamhaus } else { Kind::AsnRule };
    let ignored: Vec<u32> = rules.keys().copied().filter(|a| prot_set.contains(a)).collect();
    for asn in ignored {
        log(format!("  AS{asn} is protected (self-protection) – rule ignored"));
        if let Some(r) = rules.remove(&asn) {
            contributions.push(Contribution {
                policy_id: Some(r.policy_id),
                kind: kind_of(&r),
                effect: effect_of(r.action),
                label: format!("AS{asn}"),
                nets: Vec::new(),
                dropped: asn_nets
                    .get(&asn)
                    .into_iter()
                    .flatten()
                    .map(|n| (*n, Drop::ProtectedAsn))
                    .collect(),
            });
        }
    }
    for (asn, r) in &mut rules {
        if capped_set.contains(asn) && r.action == Block::Ban {
            log(format!("  AS{asn} is protected against bans – captcha instead"));
            r.action = Block::Captcha;
        }
    }
    let mut raw_ban: Vec<IpNet> = Vec::new();
    let mut raw_captcha: Vec<IpNet> = Vec::new();
    for p in sel(Source::Cidr, &[Effect::Ban], false)
        .into_iter()
        .chain(sel(Source::Cidr, &[Effect::Captcha], false))
    {
        let nets = parse_lenient([p.value.as_str()]);
        if p.effect == Effect::Ban {
            raw_ban.extend(nets.iter().copied());
        } else {
            raw_captcha.extend(nets.iter().copied());
        }
        contributions.push(Contribution {
            policy_id: Some(p.id),
            kind: Kind::CidrRule,
            effect: p.effect,
            label: with_note("CIDR", p),
            nets,
            dropped: Vec::new(),
        });
    }
    let (mut drop_asns, mut drop_prefixes) = (0usize, 0usize);
    for (asn, r) in &rules {
        let Some(pfx) = i.prefixes.get(asn) else { continue };
        let (v4_or_on, off): (Vec<IpNet>, Vec<IpNet>) = parse_lenient(pfx.iter().map(String::as_str))
            .into_iter()
            .partition(|n| i.include_ipv6 || n.addr().is_ipv4());
        let (nets, mut dropped) = plausible(v4_or_on, &format!("AS{asn}"), log);
        dropped.splice(0..0, off.into_iter().map(|n| (n, Drop::Ipv6Off)));
        match r.action {
            Block::Ban => raw_ban.extend(nets.iter().copied()),
            Block::Captcha => raw_captcha.extend(nets.iter().copied()),
        }
        if r.spamhaus {
            drop_asns += 1;
            drop_prefixes += nets.len();
        } else {
            let name = if r.name.is_empty() {
                i.asn_names.get(asn).map_or("", String::as_str)
            } else {
                r.name.as_str()
            };
            log(format!(
                "  AS{asn} {name} -> {}: {} prefixes",
                r.action.as_str(),
                nets.len()
            ));
        }
        contributions.push(Contribution {
            policy_id: Some(r.policy_id),
            kind: kind_of(r),
            effect: effect_of(r.action),
            label: format!("AS{asn}"),
            nets,
            dropped,
        });
    }
    if let (true, Some(effect)) = (drop_asns > 0, drop_effect) {
        log(format!(
            "  Spamhaus ASN-DROP -> {}: {drop_asns} ASNs, {drop_prefixes} prefixes",
            effect.as_str()
        ));
    }

    log("Carving out exemptions".to_owned());
    let ex_nets: Vec<IpNet> = exempt.iter().map(|(n, _)| *n).collect();
    let with = |extra: &[IpNet]| -> Vec<IpNet> { ex_nets.iter().chain(extra).copied().collect() };
    let ban = sub(&raw_ban, &with(&capped));
    // bans inside networks protected against bans become captchas
    let downgraded = if capped.is_empty() {
        Vec::new()
    } else {
        sub(&raw_ban, &with(&ban))
    };
    let captcha = sub(
        &raw_captcha.iter().chain(&downgraded).copied().collect::<Vec<_>>(),
        &with(&ban),
    );
    if !downgraded.is_empty() {
        for c in &mut contributions {
            if c.effect != Effect::Ban {
                continue;
            }
            let inside = subtract(&c.nets, &subtract(&c.nets, &downgraded));
            c.dropped.extend(inside.into_iter().map(|n| (n, Drop::CappedToCaptcha)));
        }
        log(format!(
            "  {} ranges in networks protected against bans: captcha instead of ban",
            downgraded.len()
        ));
    }
    log(format!(
        "  ban: {} ranges, captcha: {} ranges, {} exempt networks",
        ban.len(),
        captcha.len(),
        collapse(ex_nets.iter().copied()).len()
    ));
    let ranges = Ranges { ban, captcha };

    // hard final check: nothing protected may end up in a block (always with the real subtraction)
    check_protected(&ranges, &protected)?;
    Ok(Evaluation {
        ranges,
        exempt: exempt.into_iter().map(|(n, l)| (n.to_string(), l)).collect(),
        contributions,
        guard,
        protected,
    })
}

/// Fails when a block range overlaps something protected. Always uses the real subtraction.
pub fn check_protected(ranges: &Ranges, protected: &[(IpNet, String)]) -> Result<(), EvalError> {
    let blocked = collapse(ranges.ban.iter().chain(&ranges.captcha).copied());
    let all: Vec<IpNet> = protected.iter().map(|(n, _)| *n).collect();
    if subtract(&all, &subtract(&all, &blocked)).is_empty() {
        return Ok(());
    }
    for (n, label) in protected {
        let hit = [(Block::Ban, &ranges.ban), (Block::Captcha, &ranges.captcha)]
            .into_iter()
            .find(|(_, r)| subtract(&[*n], r) != vec![*n])
            .map(|(b, _)| b);
        if let Some(b) = hit {
            return Err(EvalError::SelfProtectionViolated(format!(
                "Self-protection violated: {} ({label}) would be hit by {} – run aborted",
                show(n),
                b.as_str()
            )));
        }
    }
    Err(EvalError::SelfProtectionViolated(
        "Self-protection violated: a protected network would be hit – run aborted".to_owned(),
    ))
}
