//! Text from outside, made safe for logs and messages.

/// External text for logs and messages: control and bidi characters become `?` (no forged log lines), and the result
/// is cut to `limit` characters plus `…`.
pub fn clean(text: &str, limit: usize) -> String {
    let mut out = String::new();
    for (n, c) in text.chars().enumerate() {
        if n == limit {
            out.push('…');
            break;
        }
        out.push(if is_control(c) { '?' } else { c });
    }
    out
}

fn is_control(c: char) -> bool {
    matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}
