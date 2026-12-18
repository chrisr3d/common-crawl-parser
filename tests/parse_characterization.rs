// Characterization tests for `parse_archive`.
//
// A characterization test pins what the code does *today*, right or wrong,
// so that a refactor can prove it changed behaviour only where intended.
// The six `parse_warc*` functions were pinned this way first; when one
// `parse_archive` replaced them, the expected values below changed only
// where that change was meant to change them.
//
// The fixture is a hand-built Archive (see `fixture_archive`), small enough
// that every expected Artifact can be written out below.

// Each test crate compiles its own copy of `common` and uses only part of
// it; `allow` silences the dead-code warnings for the rest.
#[allow(dead_code)]
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cc_extract::{Format, HostSighting, OnionEngine, Shard, Sighting, Transport};
use common::{
    Snapshot, WarcBuilder, assert_all_agree, http_response, parse, parse_with_every_combination,
    write_archive,
};

/// File name of the fixture Archive.
const ARCHIVE_NAME: &str = "CC-MAIN-20250101000000-20250101010101-00000.warc.gz";

/// The fixture's Shard. Every Page Sighting records it.
fn shard() -> Shard {
    Shard::from_archive_name(ARCHIVE_NAME)
}

// Onion addresses, each placed in the fixture to exercise one case.

/// v3 (56 chars), only in page A's `Onion-Location` HTTP header.
const HEADER_V3: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
/// v3, in page A's HTML body.
const BODY_V3: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
/// v2 (16 chars), twice in page A's body and once in page B's.
const BODY_V2: &str = "3g2upl4pq6kufc4m.onion";
/// v3 address in uppercase, `.ONION` included, in page A's body.
const UPPERCASE_V3: &str = "BBCNEWSD73HKZNO2INI43T4GBLXVYCYAC5AW4GNV7T2RCCIJH7745UQD.ONION";
/// `UPPERCASE_V3` as it is recorded: the Artifact key is always lowercase.
const UPPERCASE_V3_KEY: &str = "bbcnewsd73hkzno2ini43t4gblxvycyac5aw4gnv7t2rccijh7745uqd.onion";
/// v2, only inside `request` and `metadata` records.
const NON_RESPONSE_V2: &str = "expyuzz4wqqyqhjn.onion";
/// v3, in page C, a `text/plain` response.
const PLAIN_TEXT_V3: &str = "facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion";
/// v2 in page B's body, directly after the non-ASCII letter `é` with no
/// space. `é`'s two UTF-8 bytes are not ASCII word characters, so both
/// engines must see a word boundary before the address.
const NON_ASCII_NEIGHBOUR_V2: &str = "msydqstlz2kzerdg.onion";
/// v3, only in page D's URL.
const URL_V3: &str = "protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion";
/// v3, in page E's URL and in its body.
const URL_AND_BODY_V3: &str = "nytimesn7cgmftshazwhfgzm37qxb44r64ytbb2dj3x62d2lljsciiyd.onion";

// Tracking identifiers (made up) and cryptocurrency addresses (published
// examples), placed the same way.

/// In a script of page A and of page B.
const SCRIPT_TRACKING_ID: &str = "GTM-AB12CD3";
/// Only in page A's `Link` HTTP header.
const HEADER_TRACKING_ID: &str = "G-AB12CD34EF";
/// Only inside a `request` record.
const NON_RESPONSE_TRACKING_ID: &str = "UA-1234567-1";
/// The genesis block's bitcoin address, in page A's body.
const BITCOIN: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
/// `BITCOIN` with its last character changed, in page B's body.
const WRONG_CHECKSUM: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb";
/// In upper case in page C, a `text/plain` response (BIP-173).
const UPPERCASE_BECH32: &str = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4";
/// In page C too (EIP-55).
const ETHEREUM: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";

/// In the `Server` header of pages A and C, and C's `X-Powered-By`.
const BANNER: &str = "Example/1.0 (Unix)";

/// The address pages A and C were read from (a documentation range), in an
/// unusual spelling for C.
const ADDRESS: &str = "2001:db8::7";
const ADDRESS_WRITTEN_LONG: &str = "2001:0DB8:0:0:0:0:0:7";
/// SHA-256 of `Content-Type:Server:Set-Cookie:Onion-Location:Link`, page A's
/// header names.
const HASH_A: &str = "f1c19fdb6beec8e878df3b07dbfa36013185449591890e10994454b9cdf4630f";
/// SHA-256 of `Content-Type`, the one header of pages B, D and E.
const HASH_B: &str = "85eb00994d09e4d052a0480491f909eaf1674566972877d1a5932d0f014444b7";
/// SHA-256 of `Content-Type:server:X-Powered-By:Set-Cookie`, page C's.
const HASH_C: &str = "e767a1d13f0fd8fecab4648540dcae052c19348e6ab7e5eab5f766cad97479b7";

/// Page A: HTML with three favicon tags and most of the onions.
const PAGE_A: &str = "https://example.com/blog/post.html";
const DATE_A: &str = "2025-01-01T00:00:01Z";
/// Page B: HTML with an inline `data:` favicon only.
const PAGE_B: &str = "https://example.org/";
const DATE_B: &str = "2025-01-01T00:00:02Z";
/// Page C: plain text that merely *contains* favicon markup.
const PAGE_C: &str = "https://example.net/notes.txt";
const DATE_C: &str = "2025-01-01T00:00:03Z";
/// Pages D and E: HTML read through a Tor gateway, which serves an onion
/// service at `<address>.onion.ly`, so the page URL holds the address.
const PAGE_D: &str = "https://protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion.ly/";
const DATE_D: &str = "2025-01-01T00:00:04Z";
const PAGE_E: &str =
    "https://nytimesn7cgmftshazwhfgzm37qxb44r64ytbb2dj3x62d2lljsciiyd.onion.ly/about";
/// The Hosts of pages D and E.
const HOST_D: &str = "protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion.ly";
const HOST_E: &str = "nytimesn7cgmftshazwhfgzm37qxb44r64ytbb2dj3x62d2lljsciiyd.onion.ly";
const DATE_E: &str = "2025-01-01T00:00:05Z";

/// Build the fixture Archive: three pages, each preceded by its `request`
/// and followed by its `metadata` record, the way Common Crawl orders them,
/// then two pages as their `response` record alone.
fn fixture_archive() -> Vec<u8> {
    let page_a = format!(
        r#"<!DOCTYPE html>
<html><head>
<title>Post</title>
<link rel="icon" href="relative.png">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<meta name="msapplication-TileImage" content="https://cdn.example.com/tile.png">
<script>loadTags('{SCRIPT_TRACKING_ID}');</script>
</head><body>
<p>Search privately at {BODY_V3}.</p>
<p>Old mirror: http://{BODY_V2}/ (also written {BODY_V2}).</p>
<p>News: {UPPERCASE_V3}</p>
<p>Donate: <a href="bitcoin:{BITCOIN}">{BITCOIN}</a></p>
</body></html>"#
    );
    // The `data:` URI holds the 8-byte PNG signature, base64-encoded.
    let page_b = format!(
        r#"<html><head>
<link rel="shortcut icon" href="data:image/png;base64,iVBORw0KGgo=">
<script>loadTags("{SCRIPT_TRACKING_ID}");</script>
</head><body>Mirror list: {BODY_V2}
<p>Mistyped: {WRONG_CHECKSUM}</p>
<p>Notre café{NON_ASCII_NEIGHBOUR_V2}</p></body></html>"#
    );
    let page_c = format!(
        r#"Paste this into your page: <link rel="icon" href="/not-a-favicon.png">
Contact: {PLAIN_TEXT_V3}
Donate: {UPPERCASE_BECH32} or {ETHEREUM}
"#
    );

    WarcBuilder::new()
        .warcinfo(
            "2025-01-01T00:00:00Z",
            "isPartOf: CC-MAIN-2025-01\r\noperator: Common Crawl Admin\r\n",
        )
        .request(
            PAGE_A,
            DATE_A,
            &format!(
                "GET /blog/post.html HTTP/1.1\r\nHost: example.com\r\nReferer: http://{NON_RESPONSE_V2}/?id={NON_RESPONSE_TRACKING_ID}\r\n\r\n"
            ),
        )
        .response_with(
            PAGE_A,
            DATE_A,
            &[
                ("WARC-IP-Address", ADDRESS),
                ("WARC-Protocol", "h2"),
                ("WARC-Protocol", "tls/1.3"),
            ],
            &http_response(
                &[
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Server", BANNER),
                    ("Set-Cookie", "sid=1; Path=/"),
                    ("Set-Cookie", "lang=en"),
                    (
                        "Onion-Location",
                        &format!("http://{HEADER_V3}/blog/post.html"),
                    ),
                    (
                        "Link",
                        &format!("<https://tracker.example/js?id={HEADER_TRACKING_ID}>; rel=preload"),
                    ),
                ],
                &page_a,
            ),
        )
        .metadata(
            PAGE_A,
            DATE_A,
            &format!("fetchTimeMs: 120\r\nnote: {NON_RESPONSE_V2}\r\n"),
        )
        .request(
            PAGE_B,
            DATE_B,
            "GET / HTTP/1.1\r\nHost: example.org\r\n\r\n",
        )
        .response(
            PAGE_B,
            DATE_B,
            &http_response(&[("Content-Type", "text/html")], &page_b),
        )
        .metadata(PAGE_B, DATE_B, "fetchTimeMs: 80\r\n")
        .request(
            PAGE_C,
            DATE_C,
            "GET /notes.txt HTTP/1.1\r\nHost: example.net\r\n\r\n",
        )
        .response_with(
            PAGE_C,
            DATE_C,
            &[
                ("WARC-IP-Address", ADDRESS_WRITTEN_LONG),
                ("WARC-Protocol", "http/1.1"),
            ],
            &http_response(
                &[
                    ("Content-Type", "text/plain"),
                    ("server", BANNER),
                    ("X-Powered-By", BANNER),
                    ("Set-Cookie", "sid=2"),
                ],
                &page_c,
            ),
        )
        .metadata(PAGE_C, DATE_C, "fetchTimeMs: 95\r\n")
        .response(
            PAGE_D,
            DATE_D,
            &http_response(&[("Content-Type", "text/html")], "<p>Welcome</p>"),
        )
        .response(
            PAGE_E,
            DATE_E,
            &http_response(
                &[("Content-Type", "text/html")],
                &format!("<p>Read us at {URL_AND_BODY_V3}</p>"),
            ),
        )
        .finish()
}

/// What `parse_archive` extracts from `fixture_archive`.
fn expected_snapshot() -> Snapshot {
    let seen_on = |page_url: &str, date: &str| Sighting {
        page_url: page_url.to_string(),
        date: date.to_string(),
        shard: shard(),
    };
    let on_a = || vec![seen_on(PAGE_A, DATE_A)];
    let on_b = || vec![seen_on(PAGE_B, DATE_B)];
    let on_c = || vec![seen_on(PAGE_C, DATE_C)];
    let on_d = || vec![seen_on(PAGE_D, DATE_D)];
    let on_e = || vec![seen_on(PAGE_E, DATE_E)];
    let string_keys = |pairs: Vec<(&str, Vec<Sighting>)>| {
        pairs
            .into_iter()
            .map(|(key, sightings)| (key.to_string(), sightings))
            .collect::<BTreeMap<_, _>>()
    };
    // Every page was crawled on the same day.
    let on_hosts = |pairs: &[(&str, &[&str])]| {
        pairs
            .iter()
            .map(|(artifact, hosts)| {
                let sightings = hosts.iter().map(|host| HostSighting {
                    day: "2025-01-01".to_string(),
                    host: host.to_string(),
                });
                (artifact.to_string(), sightings.collect::<BTreeSet<_>>())
            })
            .collect::<BTreeMap<_, _>>()
    };

    Snapshot {
        // Not extracted: NON_RESPONSE_V2 (nor NON_RESPONSE_TRACKING_ID
        // below), as only `response` records are searched.
        onions: string_keys(vec![
            // The whole HTTP response is searched, headers included.
            (HEADER_V3, on_a()),
            (BODY_V3, on_a()),
            // Found in any case, recorded lowercase.
            (UPPERCASE_V3_KEY, on_a()),
            // Twice on page A but one Sighting per page; then page B.
            (BODY_V2, [on_a(), on_b()].concat()),
            // ASCII word boundaries: `é` before the address is a boundary.
            (NON_ASCII_NEIGHBOUR_V2, on_b()),
            // Onion search ignores `Content-Type`.
            (PLAIN_TEXT_V3, on_c()),
            // The page URL is searched too, as WAT's JSON repeats it.
            (URL_V3, on_d()),
            // In the URL and the body: one Sighting.
            (URL_AND_BODY_V3, on_e()),
        ]),
        // Only favicons a page declares: no root `/favicon.ico` guess.
        // Nothing from page B: its inline `data:` favicon is
        // an `inline-favicon` Artifact, not a URL. Nothing from page C:
        // favicons are only searched in HTML responses.
        favicon_urls: string_keys(vec![
            // `relative.png` resolved against the page's directory.
            ("https://example.com/blog/relative.png", on_a()),
            ("https://example.com/apple-touch-icon.png", on_a()),
            ("https://cdn.example.com/tile.png", on_a()),
        ]),
        tracking_ids: string_keys(vec![
            (SCRIPT_TRACKING_ID, [on_a(), on_b()].concat()),
            (HEADER_TRACKING_ID, on_a()),
        ]),
        // Not extracted: WRONG_CHECKSUM.
        cryptocurrencies: string_keys(vec![
            // Twice on page A, one Sighting.
            (&format!("bitcoin:{BITCOIN}"), on_a()),
            // Any content type is searched. Bech32 is recorded lowercase,
            // ethereum as written: its case is its checksum.
            (
                &format!("bitcoin:{}", UPPERCASE_BECH32.to_lowercase()),
                on_c(),
            ),
            (&format!("ethereum:{ETHEREUM}"), on_c()),
        ]),
        // Read from every response, whatever its `Content-Type`.
        server_banners: on_hosts(&[
            ("server:Example/1.0 (Unix)", &["example.com", "example.net"]),
            ("x-powered-by:Example/1.0 (Unix)", &["example.net"]),
        ]),
        cookie_names: on_hosts(&[
            ("sid", &["example.com", "example.net"]),
            ("lang", &["example.com"]),
        ]),
        hhhashes: on_hosts(&[
            // HTTP/2 by its `WARC-Protocol`, whatever the status line says.
            (&format!("hhh:2:{HASH_A}"), &["example.com"]),
            (&format!("hhh:1:{HASH_B}"), &["example.org", HOST_D, HOST_E]),
            (&format!("hhh:1:{HASH_C}"), &["example.net"]),
        ]),
        // The other responses don't say which address answered.
        ip_addresses: on_hosts(&[(ADDRESS, &["example.com", "example.net"])]),
    }
}

#[test]
fn fixture_yields_pinned_artifacts() {
    let path = write_archive(
        "fixture_yields_pinned_artifacts",
        ARCHIVE_NAME,
        &fixture_archive(),
    );
    let snapshot = parse(
        Transport::Disk(path),
        Format::Warc,
        &shard(),
        OnionEngine::Memchr,
    );
    assert_eq!(snapshot, expected_snapshot());
}

#[test]
fn every_transport_and_engine_agrees_on_fixture() {
    let path = write_archive(
        "every_transport_and_engine_agrees_on_fixture",
        ARCHIVE_NAME,
        &fixture_archive(),
    );
    assert_all_agree(&parse_with_every_combination(&path));
}

/// Environment variable naming a real downloaded `.warc.gz` Archive.
const REAL_ARCHIVE_VAR: &str = "REAL_WARC_ARCHIVE";

/// Cross-check every Transport and onion engine on a real Archive. No
/// pinned values: the fixture can't contain every oddity of the open web,
/// but a real Archive does, and all combinations must still agree on it.
///
/// `#[ignore]` keeps it out of a plain `cargo test`; run it with
///
/// ```text
/// REAL_WARC_ARCHIVE=download/CC-NEWS-...warc.gz cargo test --release -- --ignored --nocapture
/// ```
///
/// It parses the Archive six times, reads it fully into RAM for the
/// `Memory` Transport, and the `Mmap` Transport decompresses it to a copy
/// next to the Archive (several GB of disk space while it runs).
#[test]
#[ignore = "slow: parses a real Archive six times; set REAL_WARC_ARCHIVE"]
fn every_transport_and_engine_agrees_on_real_archive() {
    // `var_os` returns `None` when unset, without failing on non-UTF-8 paths.
    let Some(path) = std::env::var_os(REAL_ARCHIVE_VAR) else {
        eprintln!("skipped: set {REAL_ARCHIVE_VAR} to a downloaded .warc.gz Archive");
        return;
    };
    assert_all_agree(&parse_with_every_combination(Path::new(&path)));
}
