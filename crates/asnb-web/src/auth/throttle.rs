//! Sign-in throttle (H-3.7): 5 attempts per bucket (20 for the IPv6 /48) per 900 s, in memory only.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};

use asnb_net::{IpNet, unmap};

const WINDOW: f64 = 900.0;
const NARROW: usize = 5;
const WIDE: usize = 20;
const MAX_KEYS: usize = 10_000;
const KEEP_KEYS: usize = 9_000;

/// The refused answer. `audit` is true the first time a bucket is refused within a window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locked {
    pub audit: bool,
}

#[derive(Default)]
struct Inner {
    hits: HashMap<String, Vec<f64>>,
    /// When a bucket's lock-out was last audited.
    audited: HashMap<String, f64>,
}

pub struct Throttle {
    inner: Mutex<Inner>,
    narrow: usize,
    wide: usize,
}

impl Default for Throttle {
    fn default() -> Throttle {
        Throttle::new()
    }
}

fn network(ip: IpAddr, len: u8) -> String {
    IpNet::new(ip, len).map_or_else(|_| ip.to_string(), |n| n.trunc().to_string())
}

/// The bucket keys and limits for `who`: an address (IPv6 per /64 and per /48) or any other text (cut to 64).
fn buckets(who: &str, narrow: usize, wide: usize) -> Vec<(String, usize)> {
    let Ok(ip) = who.parse::<IpAddr>() else {
        return vec![(who.chars().take(64).collect(), narrow)];
    };
    match ip {
        IpAddr::V4(_) => vec![(ip.to_string(), narrow)],
        IpAddr::V6(_) => {
            let plain = unmap(ip);
            if plain.is_ipv4() {
                return vec![(plain.to_string(), narrow)];
            }
            vec![(network(ip, 64), narrow), (format!("w:{}", network(ip, 48)), wide)]
        }
    }
}

impl Throttle {
    pub fn new() -> Throttle {
        Throttle::with_limits(NARROW, WIDE)
    }

    /// A throttle with its own limits per window: `narrow` per address (IPv6 /64), `wide` per IPv6 /48.
    pub fn with_limits(narrow: usize, wide: usize) -> Throttle {
        Throttle {
            inner: Mutex::new(Inner::default()),
            narrow,
            wide,
        }
    }

    /// Counts an attempt before the password is checked. Returns the bucket keys for [`Throttle::forgive`], or
    /// [`Locked`] (the refused attempt is not recorded).
    pub fn attempt(&self, who: &str, now: f64) -> Result<Vec<String>, Locked> {
        let keys = buckets(who, self.narrow, self.wide);
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let st = &mut *g;
        if st.hits.len() > MAX_KEYS {
            st.hits.retain(|_, v| v.last().is_some_and(|t| now - t < WINDOW));
            if st.hits.len() > KEEP_KEYS {
                let mut order: Vec<(f64, String)> = st
                    .hits
                    .iter()
                    .map(|(k, v)| (v.last().copied().unwrap_or(0.0), k.clone()))
                    .collect();
                order.sort_by(|a, b| a.0.total_cmp(&b.0));
                let drop_n = st.hits.len() - KEEP_KEYS;
                for (_, k) in order.into_iter().take(drop_n) {
                    st.hits.remove(&k);
                }
            }
        }
        st.audited.retain(|_, t| now - *t < WINDOW);
        let recent: Vec<Vec<f64>> = keys
            .iter()
            .map(|(k, _)| {
                st.hits
                    .get(k)
                    .map(|v| v.iter().copied().filter(|t| now - t < WINDOW).collect())
                    .unwrap_or_default()
            })
            .collect();
        for (i, (k, limit)) in keys.iter().enumerate() {
            if recent[i].len() >= *limit {
                st.hits.insert(k.clone(), recent[i].clone());
                let audit = !st.audited.contains_key(k);
                st.audited.insert(k.clone(), now);
                return Err(Locked { audit });
            }
        }
        for ((k, _), mut v) in keys.iter().zip(recent) {
            v.push(now);
            st.hits.insert(k.clone(), v);
        }
        Ok(keys.into_iter().map(|(k, _)| k).collect())
    }

    /// After a success: the narrow bucket is cleared, a wide one only loses this attempt.
    pub fn forgive(&self, keys: &[String]) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((first, rest)) = keys.split_first() else {
            return;
        };
        g.hits.remove(first);
        for k in rest {
            if let Some(v) = g.hits.get_mut(k) {
                v.pop();
            }
        }
    }

    /// Puts one attempt at `at` into bucket `key` (tests that fill the map).
    pub fn seed(&self, key: &str, at: f64) {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.hits.entry(key.to_owned()).or_default().push(at);
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).hits.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
