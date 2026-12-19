//! IP prefix arithmetic and the IPv4 map.

mod global;
pub mod map;
mod set;
mod text;

pub use global::{is_global_addr, is_global_net};
pub use ipnet::IpNet;
pub use set::{collapse, containing, parse_lenient, parse_strict, subtract, unmap, v4_addresses, v6_units};
pub use text::clean;
