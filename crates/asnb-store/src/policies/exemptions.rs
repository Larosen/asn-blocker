//! Exemptions: networks and whole ASNs that are cut out of every blocked range. The unlocked allow policies of
//! source `asn` and `cidr`.

use asnb_net::IpNet;
use rusqlite::{Connection, Transaction};

use super::{
    Effect, Filter, NewPolicy, Order, Origin, Policy, Source, Upserted, asn_of, count as count_policies,
    delete as delete_policies, list as list_policies, net_of, upsert as upsert_policies,
};
use crate::StoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exempt {
    Asn(u32),
    Cidr(IpNet),
}

impl Exempt {
    fn source(&self) -> Source {
        match self {
            Exempt::Asn(_) => Source::Asn,
            Exempt::Cidr(_) => Source::Cidr,
        }
    }

    /// The stored text: Python's `str(ip_network(x, strict=False))`.
    fn value(&self) -> String {
        match self {
            Exempt::Asn(asn) => asn.to_string(),
            Exempt::Cidr(net) => net.trunc().to_string(),
        }
    }
}

fn filter<'a>(source: Source) -> Filter<'a> {
    Filter {
        source: Some(source),
        effects: Some(&[Effect::Allow]),
        locked: Some(false),
        ..Filter::default()
    }
}

fn rows(c: &Connection, source: Source) -> Result<Vec<Policy>, StoreError> {
    list_policies(c, &filter(source), Order::SourceValue)
}

/// ASN exemptions, then network exemptions, each by stored text.
pub fn list(c: &Connection) -> Result<Vec<(Exempt, String)>, StoreError> {
    let mut out = Vec::new();
    for p in rows(c, Source::Asn)? {
        out.push((Exempt::Asn(asn_of(&p)?), p.note));
    }
    for p in rows(c, Source::Cidr)? {
        if let Some(net) = net_of(&p) {
            out.push((Exempt::Cidr(net), p.note));
        }
    }
    Ok(out)
}

pub fn asns(c: &Connection) -> Result<Vec<u32>, StoreError> {
    rows(c, Source::Asn)?.iter().map(asn_of).collect()
}

pub fn networks(c: &Connection) -> Result<Vec<(IpNet, String)>, StoreError> {
    Ok(rows(c, Source::Cidr)?
        .into_iter()
        .filter_map(|p| net_of(&p).map(|net| (net, p.note)))
        .collect())
}

pub fn count(c: &Connection) -> Result<u64, StoreError> {
    Ok(count_policies(c, &filter(Source::Asn))? + count_policies(c, &filter(Source::Cidr))?)
}

/// Adds the exemptions; one replaces the exemption of the same ASN or network.
pub fn add(tx: &Transaction<'_>, items: &[(Exempt, String)], origin: Origin, now: f64) -> Result<Upserted, StoreError> {
    let rows: Vec<NewPolicy> = items
        .iter()
        .map(|(e, note)| NewPolicy {
            source: e.source(),
            value: e.value(),
            effect: Effect::Allow,
            locked: false,
            name: String::new(),
            note: note.clone(),
            origin: origin.clone(),
            expires_at: None,
        })
        .collect();
    upsert_policies(tx, &rows, now)
}

pub fn delete(tx: &Transaction<'_>, e: &Exempt) -> Result<usize, StoreError> {
    let value = e.value();
    delete_policies(
        tx,
        &Filter {
            value: Some(&value),
            ..filter(e.source())
        },
    )
}
