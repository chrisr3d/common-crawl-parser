// The `tracking-id` and `cryptocurrency` kinds on Records of every Format.
//
// Which strings count is tested next to each search (`tracking_search`,
// `cryptocurrency_search`). These tests check where the extractors look: in
// a Page's content, whatever Format it is read from, and not in the Page's
// own URL. A URL such as `https://tracker.example/js?id=G-…` names the
// account of whichever site loads the script, not of the one serving it.
//
// Every Archive is parsed on every Transport.

// Each test crate compiles its own copy of `common` and uses only part of
// it; `allow` silences the dead-code warnings for the rest.
#[allow(dead_code)]
mod common;

use cc_extract::{
    CryptocurrencyExtractor, Extractor, Findings, Format, Shard, Sighting, Sightings,
    TrackingIdExtractor, parse_archive,
};
use common::{WarcBuilder, http_response, on_every_transport, wat_response_json};
use serde_json::json;

const SHARD: &str = "CC-MAIN-20250101000000-20250101010101-00000";
const PAGE: &str = "https://example.com/donate";
const DATE: &str = "2025-01-01T00:00:01Z";
/// The outer `WARC-Date` of WAT records: when the WAT was generated.
const WAT_DATE: &str = "2025-01-09T00:00:00Z";

/// A made-up identifier, and a published address of each family: the
/// genesis block's, one of BIP-350, one of EIP-55.
const TRACKING_ID: &str = "G-AB12CD34EF";
const BASE58CHECK: &str = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
const BECH32: &str = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
const ETHEREUM: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";

/// What both kinds find in `archive`, `tracking-id` first. Every Transport
/// must find the same.
fn found_in(test_name: &str, format: Format, archive: &[u8]) -> [Sightings; 2] {
    let shard = Shard::from_archive_name(SHARD);
    let archive_name = format!("{SHARD}{}", format.suffix());
    let mut runs =
        on_every_transport(test_name, &archive_name, archive).map(|(name, transport)| {
            let mut extractors: Vec<Box<dyn Extractor>> = vec![
                Box::new(TrackingIdExtractor::new()),
                Box::new(CryptocurrencyExtractor::new()),
            ];
            parse_archive(transport, format, &shard, &mut extractors)
                .unwrap_or_else(|e| panic!("{name}: parse failed: {e}"));
            let found: Vec<Sightings> = extractors
                .into_iter()
                .map(|extractor| match extractor.into_findings() {
                    Findings::Sightings(sightings) => sightings,
                    Findings::InlineFavicons(_) => unreachable!("both kinds find Sightings"),
                })
                .collect();
            (name, found)
        });
    for (name, found) in &runs[1..] {
        assert_eq!(found, &runs[0].1, "{name} differs from {}", runs[0].0);
    }
    std::mem::take(&mut runs[0].1).try_into().unwrap()
}

/// `artifacts`, each seen once, on `PAGE`.
fn on_page(artifacts: &[String]) -> Sightings {
    let sighting = Sighting {
        page_url: PAGE.to_string(),
        date: DATE.to_string(),
        shard: Shard::from_archive_name(SHARD),
    };
    artifacts
        .iter()
        .map(|artifact| (artifact.clone(), vec![sighting.clone()]))
        .collect()
}

/// The Artifacts of the three addresses.
fn every_address() -> Vec<String> {
    vec![
        format!("bitcoin:{BASE58CHECK}"),
        format!("bitcoin:{BECH32}"),
        format!("ethereum:{ETHEREUM}"),
    ]
}

/// A page with the identifier in a script and in a frame's URL, and the
/// three addresses in its text and links.
fn donation_page() -> String {
    format!(
        r#"<html><head><script>gtag('config', '{TRACKING_ID}');</script></head>
<body><noscript><iframe src="https://tracker.example/ns.html?id={TRACKING_ID}"></iframe></noscript>
<p>Bitcoin: {BASE58CHECK} or <a href="bitcoin:{BECH32}">{BECH32}</a></p>
<p>Ethereum: {ETHEREUM}</p></body></html>"#
    )
}

#[test]
fn a_warc_response_gives_what_its_body_holds() {
    let archive = WarcBuilder::new()
        .response(
            PAGE,
            DATE,
            &http_response(&[("Content-Type", "text/html")], &donation_page()),
        )
        .finish();

    let found = found_in(
        "a_warc_response_gives_what_its_body_holds",
        Format::Warc,
        &archive,
    );

    assert_eq!(
        found,
        [
            on_page(&[TRACKING_ID.to_string()]),
            on_page(&every_address())
        ]
    );
}

#[test]
fn a_warc_response_gives_what_its_headers_hold() {
    let link = format!("<https://tracker.example/js?id={TRACKING_ID}>; rel=preload");
    let archive = WarcBuilder::new()
        .response(
            PAGE,
            DATE,
            &http_response(&[("Link", &link), ("X-Donate", BASE58CHECK)], ""),
        )
        .finish();

    let found = found_in(
        "a_warc_response_gives_what_its_headers_hold",
        Format::Warc,
        &archive,
    );

    assert_eq!(
        found,
        [
            on_page(&[TRACKING_ID.to_string()]),
            on_page(&[format!("bitcoin:{BASE58CHECK}")])
        ]
    );
}

/// The bytes of a UTF-16 page hide its text; it is searched decoded.
#[test]
fn a_utf16_response_gives_what_its_text_holds() {
    let mut body = vec![0xFF, 0xFE];
    body.extend(
        donation_page()
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes()),
    );
    let archive = WarcBuilder::new()
        .response(
            PAGE,
            DATE,
            &http_response(&[("Content-Type", "text/html")], &body),
        )
        .finish();

    let found = found_in(
        "a_utf16_response_gives_what_its_text_holds",
        Format::Warc,
        &archive,
    );

    assert_eq!(
        found,
        [
            on_page(&[TRACKING_ID.to_string()]),
            on_page(&every_address())
        ]
    );
}

#[test]
fn a_wat_record_gives_what_its_json_holds() {
    let json = wat_response_json(
        PAGE,
        DATE,
        &[("X-Donate", BASE58CHECK)],
        Some(json!({
            "Head": {"Scripts": [
                {"path": "SCRIPT@/src", "url": format!("https://tracker.example/js?id={TRACKING_ID}")},
            ]},
            "Links": [
                {"path": "A@/href", "url": format!("bitcoin:{BECH32}"), "text": "tip"},
                {"path": "A@/href", "url": "/eth", "text": ETHEREUM},
            ],
        })),
    );
    let archive = WarcBuilder::new()
        .wat_metadata(PAGE, WAT_DATE, &json)
        .finish();

    let found = found_in(
        "a_wat_record_gives_what_its_json_holds",
        Format::Wat,
        &archive,
    );

    assert_eq!(
        found,
        [
            on_page(&[TRACKING_ID.to_string()]),
            on_page(&every_address())
        ]
    );
}

/// JSON gives an object's members no order: the Page's URL is left out, and
/// what comes before and after it searched, wherever it stands.
#[test]
fn a_wat_record_is_searched_on_both_sides_of_the_page_url() {
    // A `"` in a URL is escaped in the JSON: the URL goes on after it.
    let warc_headers = format!(
        r#""WARC-Header-Metadata":{{"WARC-Type":"response","WARC-Target-URI":"https://tracker.example/\"js?id=UA-1234567-1","WARC-Date":"{DATE}"}}"#
    );
    let payload = format!(
        r#""Payload-Metadata":{{"HTTP-Response-Metadata":{{"Headers":{{"X-Donate":"{BASE58CHECK}","X-Id":"{TRACKING_ID}"}}}}}}"#
    );
    for (order, json) in [
        (
            "payload_first",
            format!(r#"{{"Envelope":{{{payload},{warc_headers}}}}}"#),
        ),
        (
            "headers_first",
            format!(r#"{{"Envelope":{{{warc_headers},{payload}}}}}"#),
        ),
    ] {
        let archive = WarcBuilder::new()
            .wat_metadata(PAGE, WAT_DATE, &json)
            .finish();

        let found = found_in(
            &format!("a_wat_record_is_searched_on_both_sides_{order}"),
            Format::Wat,
            &archive,
        );

        assert_eq!(
            found,
            [
                on_page(&[TRACKING_ID.to_string()]),
                on_page(&[format!("bitcoin:{BASE58CHECK}")])
            ],
            "{order}"
        );
    }
}

/// WET serves `cryptocurrency` alone: an identifier written out as text is
/// an example, not the page's own.
#[test]
fn a_wet_record_gives_the_addresses_its_text_holds() {
    let text = format!("Send {BASE58CHECK}, {BECH32} or {ETHEREUM}\nid {TRACKING_ID}\n");
    let archive = WarcBuilder::new().conversion(PAGE, DATE, &text).finish();

    let found = found_in(
        "a_wet_record_gives_the_addresses_its_text_holds",
        Format::Wet,
        &archive,
    );

    assert_eq!(found, [on_page(&[]), on_page(&every_address())]);
}

/// In every Format, though a WAT record's JSON repeats the Page's URL.
#[test]
fn a_value_only_in_the_page_url_is_not_found() {
    let page_url =
        format!("https://tracker.example/js?id={TRACKING_ID}&to={BASE58CHECK}&or={ETHEREUM}");
    let wat_json = wat_response_json(&page_url, DATE, &[("Content-Type", "text/plain")], None);
    assert!(wat_json.contains(TRACKING_ID), "the JSON repeats the URL");

    let response = http_response(&[("Content-Type", "text/plain")], "hello");
    let archives = [
        (
            Format::Warc,
            WarcBuilder::new().response(&page_url, DATE, &response),
        ),
        (
            Format::Wat,
            WarcBuilder::new()
                .wat_metadata(&page_url, WAT_DATE, &wat_json)
                // The same with every `/` escaped, as JSON allows.
                .wat_metadata(&page_url, WAT_DATE, &wat_json.replace('/', "\\/")),
        ),
        (
            Format::Wet,
            WarcBuilder::new().conversion(&page_url, DATE, "hello\n"),
        ),
    ];
    for (format, archive) in archives {
        let found = found_in(
            &format!("a_value_only_in_the_page_url_is_not_found_{format}"),
            format,
            &archive.finish(),
        );
        assert_eq!(found, [on_page(&[]), on_page(&[])], "{format}");
    }
}
