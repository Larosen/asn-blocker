//! Log output (H-2.3): text or JSON lines on stdout, level from `LOG_LEVEL`.

use std::fmt::{self, Write as _};

use jiff::Timestamp;
use jiff::tz::TimeZone;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

/// Crates whose request URLs can carry notification tokens.
const QUIET: &str = "reqwest=warn,hyper=warn,hyper_util=warn,h2=warn,rustls=warn";

/// The `tracing` level for a Python-style `LOG_LEVEL` name, `None` if it is not one.
fn level_of(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "debug" => Some("debug"),
        "info" => Some("info"),
        "warn" | "warning" => Some("warn"),
        "error" | "critical" | "fatal" => Some("error"),
        "trace" => Some("trace"),
        _ => None,
    }
}

/// Starts logging. An invalid `LOG_LEVEL` is reported once the logger runs and `info` is used.
pub fn init() {
    let asked = std::env::var("LOG_LEVEL").ok();
    let level = asked.as_deref().and_then(level_of);
    let filter = EnvFilter::new(format!("{},{QUIET}", level.unwrap_or("info")));
    let json = std::env::var("LOG_FORMAT").is_ok_and(|v| v.eq_ignore_ascii_case("json"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stdout);
    // a second initialisation (tests) is not an error
    let _ = if json {
        builder.event_format(Json).try_init()
    } else {
        builder.event_format(Text).try_init()
    };
    if let (Some(bad), None) = (asked, level) {
        tracing::warn!("Invalid LOG_LEVEL {:?}, using info", asnb_net::clean(&bad, 40));
    }
}

fn python_level(l: &Level) -> &'static str {
    match *l {
        Level::ERROR => "ERROR",
        Level::WARN => "WARNING",
        Level::INFO => "INFO",
        Level::DEBUG | Level::TRACE => "DEBUG",
    }
}

fn local_zone() -> TimeZone {
    std::env::var("TZ")
        .ok()
        .and_then(|t| TimeZone::get(t.trim().trim_start_matches(':')).ok())
        .unwrap_or(TimeZone::UTC)
}

struct Text;

impl<S, N> FormatEvent<S, N> for Text
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(&self, ctx: &FmtContext<'_, S, N>, mut w: Writer<'_>, event: &Event<'_>) -> fmt::Result {
        let meta = event.metadata();
        let when = Timestamp::now()
            .to_zoned_datetime(local_zone())
            .strftime("%Y-%m-%d %H:%M:%S");
        write!(w, "{when} {:<7} {}: ", python_level(meta.level()), meta.target())?;
        ctx.field_format().format_fields(w.by_ref(), event)?;
        writeln!(w)
    }
}

/// The message and the other fields of an event.
#[derive(Default)]
struct Fields {
    msg: String,
    extra: Vec<String>,
    run_id: Option<i64>,
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.msg = format!("{value:?}");
        } else {
            self.extra.push(format!("{}={value:?}", field.name()));
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if field.name() == "run_id" {
            self.run_id = Some(value);
        } else {
            self.extra.push(format!("{}={value}", field.name()));
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        match i64::try_from(value) {
            Ok(v) => self.record_i64(field, v),
            Err(_) => self.extra.push(format!("{}={value}", field.name())),
        }
    }
}

struct Json;

impl<S, N> FormatEvent<S, N> for Json
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(&self, _ctx: &FmtContext<'_, S, N>, mut w: Writer<'_>, event: &Event<'_>) -> fmt::Result {
        let meta = event.metadata();
        let mut f = Fields::default();
        event.record(&mut f);
        let mut msg = f.msg;
        for e in &f.extra {
            let _ = write!(msg, " {e}");
        }
        let ts = Timestamp::now()
            .to_zoned_datetime(TimeZone::UTC)
            .strftime("%Y-%m-%dT%H:%M:%S.%3fZ")
            .to_string();
        let mut obj = serde_json::json!({
            "ts": ts,
            "level": python_level(meta.level()).to_ascii_lowercase(),
            "logger": meta.target(),
            "msg": msg,
        });
        if let (Some(id), Some(map)) = (f.run_id, obj.as_object_mut()) {
            map.insert("run_id".to_owned(), id.into());
        }
        writeln!(w, "{obj}")
    }
}
