// Tracking identifier search — the accounts a page reports its visits to
//
// Analytics, tag-management and advertising services give each customer an
// identifier, which the customer's pages carry: in an inline script, in the
// URL of a `<script src>`, or in the `<iframe>` shown to browsers without
// scripts. Two sites with the same identifier often belong together, so an
// analyst who knows one site finds the others: a lead, not a proof, since a
// copied page or a shared template brings its identifier along.
//
// `TrackingSearch` finds them in raw bytes. They have no checksum: the shape
// is all there is to check, so the bytes on either side of a match matter as
// much as the match. Recording *where* each one was seen is the caller's job
// (`extractor::TrackingIdExtractor`).

use regex::bytes::Regex;

/// The shapes searched for, one alternative per service:
///
/// - `GTM-`: a Google Tag Manager container;
/// - `G-`: a Google Analytics 4 measurement ID, one per website set up;
/// - `UA-`: a Universal Analytics property (Google Analytics until 2023),
///   an account number, then the property's number in it;
/// - `AW-`: a Google Ads account;
/// - `ca-pub-`: a Google AdSense publisher.
///
/// `[0-9]` rather than `\d`, which matches the digits of every script
/// (`٣`, `३`) and not only ASCII's. Every alternative starts with letters
/// written as they are: the `regex` crate jumps to those with SIMD, and only
/// tries the pattern there.
const TRACKING_PATTERN: &str = concat!(
    "GTM-[A-Z0-9]{6,8}",
    "|G-[A-Z0-9]{10}",
    "|UA-[0-9]{4,10}-[0-9]{1,4}",
    "|AW-[0-9]{9,11}",
    "|ca-pub-[0-9]{16}",
);

/// Finds tracking identifiers in raw bytes.
///
/// The `Regex` is compiled once, when the search is built, and used for
/// every Record.
pub struct TrackingSearch {
    pattern: Regex,
}

impl TrackingSearch {
    pub fn new() -> Self {
        Self {
            pattern: Regex::new(TRACKING_PATTERN).expect("TRACKING_PATTERN is a valid regex"),
        }
    }

    /// The identifiers in `haystack`, in order, repeated ones included.
    ///
    /// ## No look-around: the neighbours are checked by hand
    ///
    /// `UA-1234-1` is an identifier in `id=UA-1234-1&`, not in
    /// `XUA-1234-1` nor in `UA-1234-1-beta`. Other regex engines say so in
    /// the pattern, with a look-behind and a look-ahead. The `regex` crate
    /// has neither: no way is known to run them in the linear time it
    /// promises.
    /// Its `\b` is close, but takes `-` for a boundary and `_` for a letter,
    /// the reverse of what is needed here. So the pattern finds the shape,
    /// and the byte on each side of it is looked at here.
    ///
    /// Dropping a match never hides another. An identifier is made of the
    /// very bytes that may not touch it, so none can start inside another
    /// match; and each repetition takes as many characters as it can, so a
    /// shorter match would be followed by one of them.
    pub fn find_in(&self, haystack: &[u8]) -> Vec<String> {
        self.pattern
            .find_iter(haystack)
            .filter(|found| {
                // `checked_sub` gives `None` at the start of the haystack,
                // `get` past its end: no neighbour there, which is fine.
                let before = found.start().checked_sub(1).map(|i| haystack[i]);
                let after = haystack.get(found.end()).copied();
                !before.is_some_and(is_identifier_byte) && !after.is_some_and(is_identifier_byte)
            })
            // A match is plain ASCII, so no byte is lost converting it.
            .map(|found| String::from_utf8_lossy(found.as_bytes()).into_owned())
            .collect()
    }
}

/// Whether `byte` next to a match makes it part of a longer word. A byte of
/// a non-ASCII letter doesn't: no identifier holds one.
fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

impl Default for TrackingSearch {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn found_in(haystack: &str) -> Vec<String> {
        TrackingSearch::new().find_in(haystack.as_bytes())
    }

    /// One made-up identifier of each service's shape, the shortest and the
    /// longest where the length varies.
    const IDENTIFIERS: [&str; 9] = [
        "GTM-AB12CD",
        "GTM-AB12CD34",
        "G-AB12CD34EF",
        "UA-1234-1",
        "UA-1234567890-1234",
        "AW-123456789",
        "AW-12345678901",
        "ca-pub-1234567890123456",
        "GTM-ABCDEFG",
    ];

    #[test]
    fn each_identifier_is_found_where_pages_write_it() {
        for id in IDENTIFIERS {
            for page in [
                // An inline script, in either kind of quotes.
                format!("<script>gtag('config', '{id}');</script>"),
                format!(r#"<script>gtag("config", "{id}");</script>"#),
                // The URL of a script, followed by another parameter.
                format!(r#"<script src="https://tracker.example/gtag/js?id={id}&l=dataLayer">"#),
                // The frame shown without scripts.
                format!(
                    r#"<noscript><iframe src="https://tracker.example/ns.html?id={id}"></iframe></noscript>"#
                ),
                // Alone: nothing on either side.
                id.to_string(),
            ] {
                assert_eq!(found_in(&page), [id], "{page}");
            }
        }
    }

    #[test]
    fn a_letter_a_digit_or_a_dash_on_either_side_makes_it_another_word() {
        for id in IDENTIFIERS {
            for glued in [
                format!("{id}x"),
                format!("{id}-"),
                format!("x{id}"),
                format!("X{id}"),
                format!("7{id}"),
                format!("-{id}"),
            ] {
                assert!(found_in(&glued).is_empty(), "{glued}");
            }
        }
        // One digit too many, for each shape with a longest form.
        for too_long in [
            "GTM-AB12CD345",
            "G-AB12CD34EF5",
            "UA-1234-12345",
            "UA-12345678901-1",
            "AW-123456789012",
            "ca-pub-12345678901234567",
        ] {
            assert!(found_in(too_long).is_empty(), "{too_long}");
        }
    }

    #[test]
    fn other_neighbours_leave_it_whole() {
        for (before, after) in [("=", "&"), ("\"", "\""), ("/", "/"), ("_", "_"), ("é", "é")] {
            let page = format!("{before}UA-1234567-1{after}");
            assert_eq!(found_in(&page), ["UA-1234567-1"], "{page}");
        }
    }

    #[test]
    fn words_that_only_start_like_an_identifier_are_not_found() {
        for page in [
            r#"<meta http-equiv="X-UA-Compatible" content="IE=edge">"#,
            "UA-Compatible",
            // Too short, or in the wrong case.
            "GTM-AB12C",
            "G-AB12CD34E",
            "UA-123-1",
            "UA-1234567",
            "AW-12345678",
            "ca-pub-123456789012345",
            "gtm-ab12cd",
            "g-ab12cd34ef",
        ] {
            assert!(found_in(page).is_empty(), "{page}");
        }
    }

    #[test]
    fn identifiers_come_out_in_page_order_repeats_included() {
        assert_eq!(
            found_in("ids: UA-1234567-1,GTM-ABCDEFG UA-1234567-1"),
            ["UA-1234567-1", "GTM-ABCDEFG", "UA-1234567-1"]
        );
    }
}
