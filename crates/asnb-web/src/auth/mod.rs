//! Who is making a request: identity in three modes, sessions and CSRF tokens.

mod csrf;
mod identity;
mod password;
mod session;
mod setup_token;
mod throttle;

pub use csrf::{Subject, check_unsafe, csrf_token, pre_cookie, pre_token};
pub(crate) use csrf::{origin_matches, pre_owner};
pub use identity::Identity;
pub(crate) use identity::identity_of;
pub(crate) use identity::peer_addr;
pub(crate) use password::constant_eq;
pub use password::{HashSlots, MAX_PASSWORD, MIN_PASSWORD, SlotGuard, hash_password, verify_password};
pub(crate) use session::session_cookie;
pub use session::{
    COOKIE, LOCAL_PREFIX, SESSION_TTL, cookie_value, sign_in, sign_in_audited, sign_out_cookie, token_hash,
};
pub use setup_token::new_setup_token;
pub(crate) use setup_token::token_matches;
pub use throttle::{Locked, Throttle};
