//! IPv4 map: per-/16 coverage fractions and the Hilbert curve the browser lays them out on.

use crate::set::{collapse, v4_addresses};
use ipnet::IpNet;

const N: u32 = 256;
const BLOCKS: usize = 65_536;

/// Special-purpose ranges that are never routed: `(a, b, prefix_len)`.
pub const RESERVED_V4: [(u8, u8, u8); 9] = [
    (0, 0, 8),
    (10, 0, 8),
    (100, 64, 10),
    (127, 0, 8),
    (169, 254, 16),
    (172, 16, 12),
    (192, 168, 16),
    (198, 18, 15),
    (224, 0, 3),
];

/// Hilbert curve index (order 8) to cell, as in `app/static/atlas.js` `d2xy`.
pub fn hilbert_d2xy(d: u16) -> (u8, u8) {
    let (mut x, mut y) = (0u32, 0u32);
    let mut t = u32::from(d);
    let mut s = 1u32;
    while s < N {
        let rx = 1 & (t / 2);
        let ry = 1 & (t ^ rx);
        if ry == 0 {
            if rx == 1 {
                x = s - 1 - x;
                y = s - 1 - y;
            }
            std::mem::swap(&mut x, &mut y);
        }
        x += s * rx;
        y += s * ry;
        t /= 4;
        s *= 2;
    }
    (x as u8, y as u8)
}

/// Cell to Hilbert curve index, as in `app/static/atlas.js` `xy2d`.
pub fn hilbert_xy2d(x: u8, y: u8) -> u16 {
    let (mut x, mut y) = (u32::from(x), u32::from(y));
    let mut d = 0u32;
    let mut s = N / 2;
    while s > 0 {
        let rx = u32::from(x & s > 0);
        let ry = u32::from(y & s > 0);
        d += s * s * ((3 * rx) ^ ry);
        if ry == 0 {
            if rx == 1 {
                x = N - 1 - x;
                y = N - 1 - y;
            }
            std::mem::swap(&mut x, &mut y);
        }
        s /= 2;
    }
    d as u16
}

/// Whether the /16 block (`a * 256 + b`) lies in a reserved range.
pub fn is_reserved_block(block: u16) -> bool {
    let block = u32::from(block);
    RESERVED_V4.iter().any(|&(a, b, p)| {
        let start = u32::from(a) * 256 + u32::from(b);
        (start..start + (1u32 << (16 - u32::from(p)))).contains(&block)
    })
}

struct Layer {
    frac: Vec<f32>,
    addresses: u64,
    v6: usize,
}

impl Layer {
    fn new(nets: &[IpNet]) -> Layer {
        let nets = collapse(nets.iter().copied());
        let mut frac = vec![0.0f32; BLOCKS];
        let mut v6 = 0;
        for net in &nets {
            let IpNet::V4(n) = net else {
                v6 += 1;
                continue;
            };
            let len = u32::from(n.prefix_len());
            let block = (u32::from(n.network()) >> 16) as usize;
            if len <= 16 {
                let end = (block + (1usize << (16 - len))).min(BLOCKS);
                frac[block..end].fill(1.0);
            } else if let Some(f) = frac.get_mut(block) {
                *f = (*f + (1u64 << (32 - len)) as f32 / 65_536.0).min(1.0);
            }
        }
        Layer {
            frac,
            addresses: v4_addresses(&nets),
            v6,
        }
    }

    fn bytes(&self, out: &mut Vec<u8>) {
        // A small range must not round down to "nothing here".
        let byte = |f: &f32| (f.min(1.0) * 255.0).round().max(if *f > 0.0 { 1.0 } else { 0.0 }) as u8;
        out.extend(self.frac.iter().map(byte));
    }
}

/// Per-/16 ban and captcha coverage of the IPv4 space.
pub struct Coverage {
    ban: Layer,
    captcha: Layer,
}

impl Coverage {
    /// Overlapping or duplicate input is collapsed first, so nothing is counted twice.
    pub fn from_ranges(ban: &[IpNet], captcha: &[IpNet]) -> Coverage {
        Coverage {
            ban: Layer::new(ban),
            captcha: Layer::new(captcha),
        }
    }

    /// Fraction (0.0-1.0) of the block covered by ban ranges.
    pub fn ban(&self, block: u16) -> f32 {
        self.ban.frac[usize::from(block)]
    }

    /// Fraction (0.0-1.0) of the block covered by captcha ranges.
    pub fn captcha(&self, block: u16) -> f32 {
        self.captcha.frac[usize::from(block)]
    }

    pub fn ban_addresses(&self) -> u64 {
        self.ban.addresses
    }

    pub fn captcha_addresses(&self) -> u64 {
        self.captcha.addresses
    }

    /// IPv6 nets in the collapsed ban plus captcha lists.
    pub fn v6_ranges(&self) -> usize {
        self.ban.v6 + self.captcha.v6
    }

    /// 65,536 ban bytes then 65,536 captcha bytes, in block order.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 * BLOCKS);
        self.ban.bytes(&mut out);
        self.captcha.bytes(&mut out);
        out
    }
}
