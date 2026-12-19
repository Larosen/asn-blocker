//! `struct utmp` of glibc on Linux (x86_64 and aarch64), 384 bytes per record.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use asnb_net::{is_global_addr, unmap};

use crate::inputs::Session;
use crate::selfprotect::{MAX_SESSIONS, outside_text};

const SIZE: usize = 384;
const USER_PROCESS: i16 = 7;

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    outside_text(&String::from_utf8_lossy(&b[..end]))
}

fn i32_at(r: &[u8], off: usize) -> i32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&r[off..off + 4]);
    i32::from_le_bytes(b)
}

/// Only `ut_addr_v6`, which sshd fills in. `ut_host` is free text that local tools writing utmp can set to anything;
/// trusting it would let a local user exempt any address.
fn addr(a: &[u8]) -> Option<IpAddr> {
    let mut raw = [0u8; 16];
    raw.copy_from_slice(a);
    if raw[4..].iter().any(|&b| b != 0) {
        return Some(unmap(IpAddr::V6(Ipv6Addr::from(raw))));
    }
    (raw[..4] != [0; 4]).then(|| IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3])))
}

/// The login sessions with a public remote address (at most [`MAX_SESSIONS`]); a trailing partial record is ignored.
pub fn parse(bytes: &[u8]) -> Vec<Session> {
    let mut out = Vec::new();
    for r in bytes.as_chunks::<SIZE>().0 {
        if i16::from_le_bytes([r[0], r[1]]) != USER_PROCESS {
            continue;
        }
        let Some(ip) = addr(&r[348..364]).filter(|ip| is_global_addr(*ip)) else {
            continue;
        };
        if out.len() == MAX_SESSIONS {
            break;
        }
        out.push(Session {
            ip,
            user: cstr(&r[44..76]),
            line: cstr(&r[8..40]),
            since: i64::from(i32_at(r, 340)),
        });
    }
    out
}
