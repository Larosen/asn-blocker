//! The routing-table load: download `table.jsonl`, build the new table next to the old one, swap it in when it is
//! plausible (D-3.2, D-11.23).

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::PoisonError;

use asnb_net::clean;
use asnb_sources::bgptools::table_line;
use asnb_store::routes::RoutesBuilder;
use asnb_store::settings::{self, keys};
use asnb_store::{StoreError, audit};
use tokio::sync::OwnedMutexGuard;

use crate::engine::Engine;
use crate::events::{Event, Load};

/// A manual refresh within this many seconds of the last try is refused.
const MIN_GAP: f64 = 600.0;
const RAW_FILE: &str = "routes.jsonl.part";
/// A longer line is not a table line: the load fails instead of buffering it.
const MAX_LINE: usize = 64 * 1024;

/// Why a refresh did not happen or did not succeed. The texts are shown to the user.
#[derive(Debug, thiserror::Error)]
pub enum RefreshError {
    #[error("The routing table is being loaded right now")]
    Running,
    #[error("Tried a moment ago – please wait a few minutes")]
    TooSoon,
    /// The download or the build failed; the old table stays.
    #[error("{0}")]
    Failed(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

pub(crate) type Plausible = fn(u64, u64) -> Result<(), String>;

impl Engine {
    /// Loads the routing table now and waits for the result. `user`: a manual refresh (audited, and refused with
    /// `TooSoon` within 600 s of the last try); `None`: the scheduler's.
    pub async fn refresh_routing(&self, user: Option<&str>) -> Result<(), RefreshError> {
        let guard = self.begin_routing(user).await?;
        self.load_routing(guard).await
    }

    /// Like [`Engine::refresh_routing`], but the load runs in its own task; the checks are done before this returns.
    pub async fn start_routing_refresh(&self, user: Option<&str>) -> Result<(), RefreshError> {
        let guard = self.begin_routing(user).await?;
        let engine = self.clone();
        tokio::spawn(async move {
            // the failure is stored and logged by the load itself
            let _ = engine.load_routing(guard).await;
        });
        Ok(())
    }

    /// Replaces the plausibility check of the next loads. For tests: the real thresholds need a million lines.
    #[cfg(feature = "test-support")]
    pub fn set_routing_plausibility(&self, f: fn(u64, u64) -> Result<(), String>) {
        *self.inner.bg.plausible.lock().unwrap_or_else(PoisonError::into_inner) = f;
    }

    async fn begin_routing(&self, user: Option<&str>) -> Result<OwnedMutexGuard<()>, RefreshError> {
        let guard = self
            .inner
            .bg
            .routing
            .clone()
            .try_lock_owned()
            .map_err(|_| RefreshError::Running)?;
        let (now, user) = (self.inner.env.now(), user.map(str::to_owned));
        let allowed = self
            .inner
            .db
            .write(move |tx| {
                let tried = settings::get(tx, &keys::ROUTES_TRIED)?;
                if user.is_some() && tried.is_some_and(|t| now - t < MIN_GAP) {
                    return Ok(false);
                }
                // a second click right away gets TooSoon, not a second download
                settings::put(tx, &keys::ROUTES_TRIED, &Some(now))?;
                if let Some(u) = &user {
                    audit::record(tx, now, u, "routing.refresh", None)?;
                }
                Ok(true)
            })
            .await?;
        if allowed { Ok(guard) } else { Err(RefreshError::TooSoon) }
    }

    async fn load_routing(&self, _guard: OwnedMutexGuard<()>) -> Result<(), RefreshError> {
        let result = self.download_and_build().await;
        let now = self.inner.env.now();
        let stored = match &result {
            Ok((v4, v6)) => {
                tracing::info!("Routing table loaded: {v4} IPv4 and {v6} IPv6 prefixes");
                let count = i64::try_from(v4 + v6).unwrap_or(i64::MAX);
                self.inner
                    .db
                    .write(move |tx| {
                        settings::put(tx, &keys::ROUTES_UPDATED, &Some(now))?;
                        settings::put(tx, &keys::ROUTES_COUNT, &count)?;
                        settings::put(tx, &keys::ROUTES_ERROR, &None)
                    })
                    .await
            }
            Err(msg) => {
                let text = clean(msg, 300);
                tracing::warn!("Routing table: {text}");
                self.inner
                    .db
                    .write(move |tx| settings::put(tx, &keys::ROUTES_ERROR, &Some(text)))
                    .await
            }
        };
        self.inner.events.emit(Event::LoadFinished {
            what: Load::Routing,
            ok: result.is_ok() && stored.is_ok(),
        });
        stored?;
        result.map(|_| ()).map_err(RefreshError::Failed)
    }

    /// The unique IPv4 and IPv6 prefixes of the new table, or why it was not loaded.
    async fn download_and_build(&self) -> Result<(u64, u64), String> {
        let dir = self.inner.bg.routes.data_dir().to_owned();
        let raw = dir.join(RAW_FILE);
        // a leftover of a load that was cut off
        let _ = tokio::fs::remove_file(&raw).await;
        let built = match self.inner.sources.download_routing_table(&raw).await {
            Ok(_) => {
                let check = *self.inner.bg.plausible.lock().unwrap_or_else(PoisonError::into_inner);
                let (dir, raw) = (dir.clone(), raw.clone());
                match tokio::task::spawn_blocking(move || build(&dir, &raw, check)).await {
                    Ok(Ok(counts)) => Ok(counts),
                    Ok(Err(StoreError::Invalid(m))) => Err(m),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(e) => Err(e.to_string()),
                }
            }
            Err(e) => Err(e.to_string()),
        };
        // the download is not needed any more, whatever came of it
        let _ = tokio::fs::remove_file(&raw).await;
        built
    }
}

fn build(dir: &Path, raw: &Path, check: Plausible) -> Result<(u64, u64), StoreError> {
    let io_err = |source: io::Error| match source.kind() {
        io::ErrorKind::InvalidData => StoreError::Invalid(source.to_string()),
        _ => StoreError::Io {
            path: raw.to_owned(),
            source,
        },
    };
    let mut builder = RoutesBuilder::begin(dir)?;
    let mut lines = Lines::new(File::open(raw).map_err(io_err)?);
    while let Some(line) = lines.next_line().map_err(io_err)? {
        if let Some((net, asn)) = table_line(&line) {
            builder.insert(&net, asn)?;
        }
    }
    builder.finish(check)
}

/// Splits a byte stream into lines the way Python's `str.splitlines()` does: at `\n`, `\r`, `\r\n`, `\v`, `\f`,
/// `\x1c`-`\x1e`, `\x85`, U+2028 and U+2029. Invalid UTF-8 becomes U+FFFD.
struct Lines<R> {
    reader: R,
    buf: Vec<u8>,
    start: usize,
    /// Bytes after `start` that are known to hold no line break.
    scanned: usize,
    eof: bool,
}

impl<R: Read> Lines<R> {
    fn new(reader: R) -> Self {
        Lines {
            reader,
            buf: Vec::new(),
            start: 0,
            scanned: 0,
            eof: false,
        }
    }

    fn next_line(&mut self) -> io::Result<Option<String>> {
        let too_long = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "a line of the routing table is longer than 64 KiB",
            )
        };
        loop {
            let pending = &self.buf[self.start..];
            match find_break(pending, self.scanned, self.eof) {
                Ok((end, next)) => {
                    if end > MAX_LINE {
                        return Err(too_long());
                    }
                    let line = String::from_utf8_lossy(&pending[..end]).into_owned();
                    self.start += next;
                    self.scanned = 0;
                    return Ok(Some(line));
                }
                Err(scanned) => self.scanned = scanned,
            }
            if pending.len() > MAX_LINE + 2 {
                return Err(too_long());
            }
            if self.eof {
                if pending.is_empty() {
                    return Ok(None);
                }
                let line = String::from_utf8_lossy(pending).into_owned();
                self.start = self.buf.len();
                self.scanned = 0;
                return Ok(Some(line));
            }
            self.buf.drain(..self.start);
            self.start = 0;
            let mut chunk = [0u8; 64 * 1024];
            let n = self.reader.read(&mut chunk)?;
            if n == 0 {
                self.eof = true;
            } else {
                self.buf.extend_from_slice(&chunk[..n]);
            }
        }
    }
}

/// The first line break in `s`, scanning from `from` (bytes before it are known to hold none): where the line ends and
/// where the next one starts. `Err(n)`: no break yet; the next scan can start at `n` (a break that may continue in
/// the next chunk is not passed).
fn find_break(s: &[u8], from: usize, eof: bool) -> Result<(usize, usize), usize> {
    for (i, &b) in s.iter().enumerate().skip(from) {
        match b {
            b'\n' | 0x0b | 0x0c | 0x1c..=0x1e => return Ok((i, i + 1)),
            b'\r' => match s.get(i + 1) {
                Some(b'\n') => return Ok((i, i + 2)),
                Some(_) => return Ok((i, i + 1)),
                None if eof => return Ok((i, i + 1)),
                None => return Err(i),
            },
            // U+0085 is C2 85
            0xc2 => match s.get(i + 1) {
                Some(0x85) => return Ok((i, i + 2)),
                None if !eof => return Err(i),
                _ => {}
            },
            // U+2028 and U+2029 are E2 80 A8 and E2 80 A9
            0xe2 => match (s.get(i + 1), s.get(i + 2)) {
                (Some(0x80), Some(0xa8 | 0xa9)) => return Ok((i, i + 3)),
                (None, _) | (Some(0x80), None) if !eof => return Err(i),
                _ => {}
            },
            _ => {}
        }
    }
    Err(s.len())
}
