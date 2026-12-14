//! systemd-logind's session registry (`/run/systemd/sessions`): one `key=value` file per session. Remote logins carry
//! `REMOTE_HOST`, the client address (with `UseDNS no`).

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::Path;

use asnb_net::{is_global_addr, unmap};

use crate::inputs::Session;

fn global_ip(host: &str) -> Option<IpAddr> {
    let h = host.trim();
    let h = h.strip_prefix('[').unwrap_or(h);
    let h = h.strip_suffix(']').unwrap_or(h);
    h.parse().ok().map(unmap).filter(|ip| is_global_addr(*ip))
}

fn parse_file(name: &str, text: &str) -> Option<Session> {
    let kv: HashMap<&str, &str> = text.lines().filter_map(|l| l.split_once('=')).collect();
    let ip = global_ip(kv.get("REMOTE_HOST").copied().unwrap_or(""))?;
    if kv.get("STATE") == Some(&"closing") {
        return None;
    }
    let since = kv
        .get("REALTIME")
        .filter(|v| (1..=20).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<u128>().ok())
        .map_or(0, |us| i64::try_from(us / 1_000_000).unwrap_or(i64::MAX));
    let line = match kv.get("TTY") {
        Some(t) if !t.is_empty() => (*t).to_owned(),
        _ => format!("session {name}"),
    };
    Some(Session {
        ip,
        user: kv.get("USER").copied().unwrap_or("").to_owned(),
        line,
        since,
    })
}

/// Sessions in file-name order. A file that cannot be read (the session closed meanwhile) is skipped.
pub fn parse_dir(path: &Path) -> Result<Vec<Session>, io::Error> {
    let mut names = Vec::new();
    for e in std::fs::read_dir(path)? {
        let p = e?.path();
        if p.extension().is_some_and(|x| x == "ref") || !p.is_file() {
            continue;
        }
        if let Some(n) = p.file_name().and_then(|n| n.to_str()) {
            names.push(n.to_owned());
        }
    }
    names.sort();
    let mut out = Vec::new();
    for n in names {
        let Ok(bytes) = std::fs::read(path.join(&n)) else {
            continue;
        };
        out.extend(parse_file(&n, &String::from_utf8_lossy(&bytes)));
    }
    Ok(out)
}
