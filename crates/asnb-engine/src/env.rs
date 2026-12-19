//! The only place that reads the clock or randomness. Production code uses [`Env::system`]; tests use [`Env::manual`]
//! and move the clock themselves.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::inputs::Session;

/// Clock, randomness and the paths of the SSH-session files. Cloning shares the (manual) state.
#[derive(Clone)]
pub struct Env {
    inner: Arc<Inner>,
}

struct Inner {
    utmp: PathBuf,
    sessions: PathBuf,
    /// The local time zone, from `TZ`, read once.
    zone: Zone,
    /// `None`: the system clock.
    manual: Option<Mutex<Manual>>,
}

struct Manual {
    now: f64,
    random: VecDeque<f64>,
    sessions: Vec<Session>,
    sessions_status: String,
}

impl Env {
    pub fn system(utmp: PathBuf, sessions: PathBuf) -> Env {
        Env::build(utmp, sessions, None)
    }

    /// A clock that only moves with [`Env::set_now`] and [`Env::advance`].
    pub fn manual(now: f64) -> Env {
        Env::build(
            PathBuf::from("/nonexistent/utmp"),
            PathBuf::from("/nonexistent/sessions"),
            Some(Mutex::new(Manual {
                now,
                random: VecDeque::new(),
                sessions: Vec::new(),
                sessions_status: "ok".to_owned(),
            })),
        )
    }

    fn build(utmp: PathBuf, sessions: PathBuf, manual: Option<Mutex<Manual>>) -> Env {
        Env {
            inner: Arc::new(Inner {
                utmp,
                sessions,
                zone: Zone::parse(std::env::var("TZ").ok().as_deref()),
                manual,
            }),
        }
    }

    /// The same environment with the time zone of `tz` (a `TZ` value: an IANA name or a POSIX offset) instead of the
    /// process's. For tests. A manual
    /// clock and its random queue are copied, not shared: later changes to either copy do not reach the other.
    #[doc(hidden)]
    pub fn with_tz(self, tz: Option<&str>) -> Env {
        Env {
            inner: Arc::new(Inner {
                utmp: self.inner.utmp.clone(),
                sessions: self.inner.sessions.clone(),
                zone: Zone::parse(tz),
                manual: self.inner.manual.as_ref().map(|m| {
                    let m = m.lock().unwrap_or_else(PoisonError::into_inner);
                    Mutex::new(Manual {
                        now: m.now,
                        random: m.random.clone(),
                        sessions: m.sessions.clone(),
                        sessions_status: m.sessions_status.clone(),
                    })
                }),
            }),
        }
    }

    /// Epoch seconds.
    pub fn now(&self) -> f64 {
        match &self.inner.manual {
            Some(m) => m.lock().unwrap_or_else(PoisonError::into_inner).now,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64()),
        }
    }

    /// Uniform in [0, 1). A manual environment hands out the pushed values first, then 0.5.
    pub fn random(&self) -> f64 {
        match &self.inner.manual {
            Some(m) => m
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .random
                .pop_front()
                .unwrap_or(0.5),
            None => {
                let mut b = [0u8; 8];
                if getrandom::fill(&mut b).is_err() {
                    return 0.5;
                }
                // the top 53 bits fill an f64 mantissa exactly
                (u64::from_le_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
            }
        }
    }

    /// Manual environments only; no effect on the system clock.
    pub fn set_now(&self, now: f64) {
        if let Some(m) = &self.inner.manual {
            m.lock().unwrap_or_else(PoisonError::into_inner).now = now;
        }
    }

    /// Manual environments only.
    pub fn advance(&self, seconds: f64) {
        if let Some(m) = &self.inner.manual {
            m.lock().unwrap_or_else(PoisonError::into_inner).now += seconds;
        }
    }

    /// Manual environments only: values `random()` returns next, in order.
    pub fn push_random(&self, values: &[f64]) {
        if let Some(m) = &self.inner.manual {
            m.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .random
                .extend(values.iter().copied());
        }
    }

    /// The active SSH sessions: read from the utmp and logind paths for the system environment, what
    /// [`Env::set_sessions`] set for a manual one.
    pub fn sessions(&self) -> Vec<Session> {
        match &self.inner.manual {
            Some(m) => m.lock().unwrap_or_else(PoisonError::into_inner).sessions.clone(),
            None => crate::selfprotect::sessions(self).0,
        }
    }

    /// Manual environments only.
    pub fn set_sessions(&self, sessions: Vec<Session>) {
        if let Some(m) = &self.inner.manual {
            m.lock().unwrap_or_else(PoisonError::into_inner).sessions = sessions;
        }
    }

    /// How reading the sessions went (`selfprotect::sessions`): `ok`, `not mounted` or `not readable: …`.
    pub fn sessions_status(&self) -> String {
        match &self.inner.manual {
            Some(m) => m.lock().unwrap_or_else(PoisonError::into_inner).sessions_status.clone(),
            None => crate::selfprotect::sessions(self).1,
        }
    }

    /// Manual environments only.
    pub fn set_sessions_status(&self, status: &str) {
        if let Some(m) = &self.inner.manual {
            m.lock().unwrap_or_else(PoisonError::into_inner).sessions_status = status.to_owned();
        }
    }

    /// `HH:MM:SS` of `t` in the local time zone (the offset `TZ` gave at start).
    pub fn local_hms(&self, t: f64) -> String {
        let t = t.floor() as i64;
        let s = t.saturating_add(self.inner.zone.offset_at(t)).rem_euclid(86_400);
        format!("{:02}:{:02}:{:02}", s / 3600, s % 3600 / 60, s % 60)
    }

    pub fn utmp_path(&self) -> &Path {
        &self.inner.utmp
    }

    pub fn sessions_path(&self) -> &Path {
        &self.inner.sessions
    }
}

/// The local time zone.
enum Zone {
    /// Seconds east of UTC (a POSIX `TZ` value).
    Fixed(i64),
    /// An IANA name, resolved with the bundled zone database.
    Named(jiff::tz::TimeZone),
}

impl Zone {
    /// An IANA name (`Europe/Berlin`, also with a leading `:`) first, else a POSIX offset; anything else is UTC.
    fn parse(tz: Option<&str>) -> Zone {
        if let Some(name) = tz.map(|t| t.trim().trim_start_matches(':')).filter(|n| !n.is_empty())
            && let Ok(zone) = jiff::tz::TimeZone::get(name)
        {
            return Zone::Named(zone);
        }
        Zone::Fixed(tz_offset(tz))
    }

    fn offset_at(&self, t: i64) -> i64 {
        match self {
            Zone::Fixed(o) => *o,
            Zone::Named(z) => jiff::Timestamp::from_second(t).map_or(0, |ts| i64::from(z.to_offset(ts).seconds())),
        }
    }
}

/// Seconds east of UTC for a POSIX `TZ` value such as `UTC`, `CET-1` or `<-03>3`. A zone with daylight-saving rules
/// is not understood and counts as UTC; names are handled by [`Zone::parse`].
fn tz_offset(tz: Option<&str>) -> i64 {
    let Some(tz) = tz.map(str::trim) else { return 0 };
    let rest = if let Some(r) = tz.strip_prefix('<') {
        match r.split_once('>') {
            Some((_, r)) => r,
            None => return 0,
        }
    } else {
        tz.trim_start_matches(|c: char| c.is_ascii_alphabetic())
    };
    let (sign, digits) = match rest.as_bytes().first() {
        Some(b'-') => (1, &rest[1..]),
        Some(b'+') => (-1, &rest[1..]),
        _ => (-1, rest),
    };
    let mut parts = digits.split(':');
    let mut field = |max: i64| -> Option<i64> {
        parts
            .next()
            .map_or(Some(0), |p| p.parse::<i64>().ok().filter(|v| (0..=max).contains(v)))
    };
    match (field(24), field(59), field(59)) {
        (Some(h), Some(m), Some(s)) => sign * (h * 3600 + m * 60 + s),
        _ => 0,
    }
}
