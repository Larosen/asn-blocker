#![allow(clippy::unwrap_used, clippy::expect_used)]
use asnb_net::clean;

#[test]
fn clean_matches_python() {
    assert_eq!(clean("a\u{202e}b\nc", 120), "a?b?c");
    assert_eq!(clean(&"x".repeat(130), 120), format!("{}…", "x".repeat(120)));
    assert_eq!(clean(&"x".repeat(120), 120), "x".repeat(120));
    assert_eq!(clean("é", 120), "é");
    // the full class: C0, DEL and C1, zero-width and direction marks, embeddings, isolates
    assert_eq!(
        clean("\u{0}\u{1f}\u{7f}\u{9f}\u{200b}\u{200f}\u{202a}\u{2066}\u{2069}", 120),
        "?????????"
    );
    // neighbours of the ranges stay
    assert_eq!(
        clean("\u{a0}\u{200a}\u{2010}\u{202f}\u{2065}\u{206a}", 120),
        "\u{a0}\u{200a}\u{2010}\u{202f}\u{2065}\u{206a}"
    );
    // the limit counts characters, not bytes
    assert_eq!(clean("ééé", 2), "éé…");
    // control characters are replaced before cutting
    assert_eq!(clean("\n\n\n", 2), "??…");
}
