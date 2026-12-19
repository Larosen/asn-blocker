//! Python's `int()` text rules, shared by the legacy migration and the readers of stored ASN values.

/// Python's `int(s)` (base 10) as sign and ASCII digits (underscores removed), or `None` if it fails. CPython first
/// maps non-ASCII white space to ' ' and Unicode decimal digits to ASCII digits (any other non-ASCII character fails),
/// then reads ASCII white space, an optional sign, digits with single underscores between them, ASCII white space;
/// more than 4300 digits fail.
pub(crate) fn parse(s: &str) -> Option<(bool, String)> {
    let mut ascii = Vec::with_capacity(s.len());
    for c in s.chars() {
        match u8::try_from(c) {
            Ok(b) if b < 0x7f => ascii.push(b),
            _ if c.is_whitespace() => ascii.push(b' '),
            _ => ascii.push(b'0' + decimal_digit(c)?),
        }
    }
    let is_space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
    let mut body = ascii.as_slice();
    while let [first, rest @ ..] = body
        && is_space(first)
    {
        body = rest;
    }
    while let [rest @ .., last] = body
        && is_space(last)
    {
        body = rest;
    }
    let mut negative = false;
    if let [sign @ (b'+' | b'-'), rest @ ..] = body {
        negative = *sign == b'-';
        body = rest;
    }
    let (mut digits, mut after_digit) = (String::new(), false);
    for b in body {
        match b {
            b'0'..=b'9' => {
                digits.push(char::from(*b));
                after_digit = true;
            }
            b'_' if after_digit => after_digit = false,
            _ => return None,
        }
    }
    (after_digit && digits.len() <= 4300).then_some((negative, digits))
}

/// The value of a non-ASCII Unicode decimal digit.
fn decimal_digit(c: char) -> Option<u8> {
    let c = u32::from(c);
    DECIMAL_ZEROS
        .iter()
        .find_map(|zero| c.checked_sub(*zero).filter(|d| *d < 10))
        .and_then(|d| u8::try_from(d).ok())
}

/// The zero of every run of ten non-ASCII decimal digits, from the Unicode 15.1 data of Python 3.13:
/// `[c for c in range(0x80, 0x110000) if unicodedata.decimal(chr(c), None) == 0]`.
const DECIMAL_ZEROS: [u32; 67] = [
    0x660, 0x6f0, 0x7c0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xbe6, 0xc66, 0xce6, 0xd66, 0xde6, 0xe50, 0xed0, 0xf20,
    0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80, 0x1a90, 0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0,
    0xa900, 0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0xff10, 0x104a0, 0x10d30, 0x11066, 0x110f0, 0x11136, 0x111d0, 0x112f0,
    0x11450, 0x114d0, 0x11650, 0x116c0, 0x11730, 0x118e0, 0x11950, 0x11c50, 0x11d50, 0x11da0, 0x11f50, 0x16a60,
    0x16ac0, 0x16b50, 0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6, 0x1e140, 0x1e2f0, 0x1e4f0, 0x1e950, 0x1fbf0,
];
