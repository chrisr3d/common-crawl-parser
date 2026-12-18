// The kinds describing the server, `server-banner` and `cookie-name`, and
// what they are built on: the response headers a Record gives, and the Host
// and day of a Host Sighting.
//
// Archives are parsed on every Transport.

// Each test crate compiles its own copy of `common` and uses only part of
// it; `allow` silences the dead-code warnings for the rest.
#[allow(dead_code)]
mod common;

use cc_extract::{
    ArtifactKind, CookieNameExtractor, Extractor, Findings, Format, HostSighting, HostSightings,
    PageRecord, ServerBannerExtractor, Shard, WarcResponse, WatMetadata, parse_archive,
};
use common::{WarcBuilder, http_response, on_every_transport};

const PAGE: &str = "https://example.com/";
const DATE: &str = "2025-01-01T00:00:01Z";

/// A WARC `response` record of `page_url`, answered with `http_response`.
fn warc_record<'a>(page_url: &'a str, date: &'a str, http_response: &'a [u8]) -> PageRecord<'a> {
    PageRecord::Warc(WarcResponse {
        page_url,
        date,
        identified_payload_type: None,
        http_response,
    })
}

/// The JSON of a WAT record whose `Headers` member is `headers`, as given:
/// `serde_json::json!` would sort its members by name.
fn wat_json_with_headers(headers: &str) -> String {
    format!(
        r#"{{"Envelope":{{"WARC-Header-Metadata":{{"WARC-Type":"response","WARC-Target-URI":"{PAGE}","WARC-Date":"{DATE}"}},"Payload-Metadata":{{"HTTP-Response-Metadata":{{"Headers":{headers}}}}}}}}}"#
    )
}

/// The response headers of `record`, as text.
fn headers_of(record: &PageRecord<'_>) -> Vec<(String, String)> {
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
    record
        .response_headers()
        .iter()
        .map(|header| (text(header.name), text(header.value)))
        .collect()
}

/// `(name, value)` pairs, as `headers_of` gives them.
fn pairs(headers: &[(&str, &str)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

// ---------------------------------------------------------------------------
// The response headers of a Record
// ---------------------------------------------------------------------------

#[test]
fn warc_headers_come_in_order_as_written() {
    let http_response = b"HTTP/1.1 200 OK\r\n\
        server: nginx\r\n\
        Set-Cookie: a=1\r\n\
        X-Time: 12:30\r\n\
        no colon here\r\n\
        X-Folded: first\r\n\
        \x20Folded: second\r\n\
        \tTabbed: third\r\n\
        X-Empty:\r\n\
        Set-Cookie:b=2 \r\n\
        \r\n\
        Body: not a header\r\n";

    assert_eq!(
        headers_of(&warc_record(PAGE, DATE, http_response)),
        pairs(&[
            ("server", "nginx"),
            ("Set-Cookie", "a=1"),
            ("X-Time", "12:30"),
            ("X-Folded", "first"),
            ("X-Empty", ""),
            ("Set-Cookie", "b=2"),
        ])
    );
}

/// WAT writes a repeated header as one member holding an array, in the place
/// of the first: the list is the WARC's when the repeats follow each other.
#[test]
fn wat_headers_are_the_warc_ones_in_document_order() {
    let http_response = b"HTTP/1.1 200 OK\r\n\
        Server: nginx\r\n\
        Set-Cookie: a=1\r\n\
        Set-Cookie: b=\"2\"\r\n\
        Age: 5\r\n\
        \r\n";
    let json =
        wat_json_with_headers(r#"{"Server":"nginx","Set-Cookie":["a=1","b=\"2\""],"Age":"5"}"#);
    let wat = PageRecord::Wat(WatMetadata::parse(PAGE, json.as_bytes()).unwrap());

    let headers = headers_of(&wat);

    assert_eq!(
        headers,
        pairs(&[
            ("Server", "nginx"),
            ("Set-Cookie", "a=1"),
            ("Set-Cookie", "b=\"2\""),
            ("Age", "5"),
        ])
    );
    assert_eq!(headers, headers_of(&warc_record(PAGE, DATE, http_response)));
}

/// The other kinds read such a record too: a header it can't use must not
/// lose them the Page.
#[test]
fn a_wat_record_with_odd_headers_is_still_read() {
    for (headers, expected) in [
        (
            r#"{"Age":5,"X":[1],"Server":"nginx"}"#,
            &[("Server", "nginx")][..],
        ),
        ("{}", &[]),
        ("null", &[]),
        ("[]", &[]),
        (r#""""#, &[]),
        // Half of a surrogate pair: valid JSON syntax, but no text.
        (r#"{"Server":"\ud83d"}"#, &[]),
    ] {
        let json = wat_json_with_headers(headers);
        let metadata = WatMetadata::parse(PAGE, json.as_bytes())
            .unwrap_or_else(|| panic!("{headers}: the record is not read"));
        assert_eq!(
            headers_of(&PageRecord::Wat(metadata)),
            pairs(expected),
            "{headers}"
        );
    }
}

// ---------------------------------------------------------------------------
// Host and day
// ---------------------------------------------------------------------------

/// The `(day, host)` of a Record of `page_url` crawled at `date`.
fn day_and_host(page_url: &str, date: &str) -> Option<(String, String)> {
    HostSighting::of(&warc_record(page_url, date, b""))
        .map(|sighting| (sighting.day, sighting.host))
}

#[test]
fn a_host_is_the_name_in_the_url_alone() {
    for (page_url, host) in [
        // One Host: neither case, scheme, port nor path counts.
        ("https://Example.com:8443/a", "example.com"),
        ("http://example.com/b", "example.com"),
        // An internationalised name, in the form DNS holds it.
        ("https://Bücher.example/", "xn--bcher-kva.example"),
        // Addresses.
        ("http://192.0.2.7:8080/", "192.0.2.7"),
        ("http://[2001:db8::1]/", "[2001:db8::1]"),
    ] {
        assert_eq!(
            day_and_host(page_url, DATE),
            Some(("2025-01-01".to_string(), host.to_string())),
            "{page_url}"
        );
    }
}

#[test]
fn a_url_without_a_host_gives_no_host_sighting() {
    for page_url in ["", "example.com/a", "mailto:someone@example.com"] {
        assert_eq!(day_and_host(page_url, DATE), None, "{page_url}");
    }
}

#[test]
fn the_day_is_the_date_without_its_time() {
    let day = |date| day_and_host(PAGE, date).map(|(day, _)| day);
    assert_eq!(day("2025-01-31T23:59:59Z").as_deref(), Some("2025-01-31"));
    assert_eq!(day("2025-02-01T00:00:00Z").as_deref(), Some("2025-02-01"));
    // A day the store's members could not be split on, or sorted by.
    for not_a_date in ["", "2025-01", "1 Jan 2025 10:00", "２０２５-01-01"] {
        assert_eq!(day(not_a_date), None, "{not_a_date}");
    }
}

// ---------------------------------------------------------------------------
// `server-banner` and `cookie-name`
// ---------------------------------------------------------------------------

const SHARD: &str = "CC-MAIN-20250101000000-20250101010101-00000";
/// The outer `WARC-Date` of WAT records: when the WAT was generated.
const WAT_DATE: &str = "2025-01-09T00:00:00Z";

/// What both kinds find in `archive`, `server-banner` first. Every
/// Transport must find the same.
fn found_in(test_name: &str, format: Format, archive: &[u8]) -> [HostSightings; 2] {
    let shard = Shard::from_archive_name(SHARD);
    let archive_name = format!("{SHARD}{}", format.suffix());
    let mut runs =
        on_every_transport(test_name, &archive_name, archive).map(|(name, transport)| {
            let mut extractors: Vec<Box<dyn Extractor>> = vec![
                Box::new(ServerBannerExtractor::new()),
                Box::new(CookieNameExtractor::new()),
            ];
            parse_archive(transport, format, &shard, &mut extractors)
                .unwrap_or_else(|e| panic!("{name}: parse failed: {e}"));
            let found: Vec<HostSightings> = extractors
                .into_iter()
                .map(|extractor| match extractor.into_findings() {
                    Findings::HostSightings(sightings) => sightings,
                    other => unreachable!("both kinds find Host Sightings, not {other:?}"),
                })
                .collect();
            (name, found)
        });
    for (name, found) in &runs[1..] {
        assert_eq!(found, &runs[0].1, "{name} differs from {}", runs[0].0);
    }
    std::mem::take(&mut runs[0].1).try_into().unwrap()
}

/// Host Sightings from `(artifact, [(day, host)])` pairs.
fn seen(artifacts: &[(&str, &[(&str, &str)])]) -> HostSightings {
    artifacts
        .iter()
        .map(|(artifact, sightings)| {
            let sightings = sightings.iter().map(|(day, host)| HostSighting {
                day: day.to_string(),
                host: host.to_string(),
            });
            (artifact.to_string(), sightings.collect())
        })
        .collect()
}

/// Each of `artifacts` seen once, on `PAGE`'s Host.
fn on_page(artifacts: &[&str]) -> HostSightings {
    let once: Vec<(&str, &[(&str, &str)])> = artifacts
        .iter()
        .map(|artifact| (*artifact, &[("2025-01-01", "example.com")][..]))
        .collect();
    seen(&once)
}

/// What both kinds find in one WARC response with these headers, whose body
/// is not HTML.
fn found_with_headers(test_name: &str, headers: &[(&str, &str)]) -> [HostSightings; 2] {
    let response = http_response(headers, "Server: not a header");
    let archive = WarcBuilder::new().response(PAGE, DATE, &response).finish();
    found_in(test_name, Format::Warc, &archive)
}

#[test]
fn banners_say_which_header_they_come_from() {
    let [banners, _] = found_with_headers(
        "banners_say_which_header_they_come_from",
        &[
            ("SERVER", "Example/1.0 (Unix)"),
            ("x-powered-by", "Example/1.0 (Unix)"),
            ("X-Powered-By", "Other"),
            ("X-Server", "not a banner"),
        ],
    );
    assert_eq!(
        banners,
        on_page(&[
            "server:Example/1.0 (Unix)",
            "x-powered-by:Example/1.0 (Unix)",
            "x-powered-by:Other",
        ])
    );
}

#[test]
fn each_cookie_gives_its_name() {
    let [_, names] = found_with_headers(
        "each_cookie_gives_its_name",
        &[
            ("Set-Cookie", "sid=a=b; Path=/"),
            ("set-cookie", " lang =en"),
            // No name: the first `=` is an attribute's, or nothing is
            // before it.
            ("Set-Cookie", "flag"),
            ("Set-Cookie", "flag; Path=/"),
            ("Set-Cookie", "=value"),
            // Sent by a browser, not by a server.
            ("Cookie", "other=1"),
        ],
    );
    assert_eq!(names, on_page(&["sid", "lang"]));
}

#[test]
fn values_empty_too_long_or_not_utf8_are_dropped() {
    let longest = "é".repeat(128);
    let too_long = format!("{longest}x");
    let long_cookie = format!("{too_long}=1");
    let mut response = http_response(
        &[
            ("Server", &longest),
            ("Server", &too_long),
            ("Server", "  "),
            ("Set-Cookie", &long_cookie),
        ],
        "",
    );
    // `é` in ISO-8859-1.
    let end = response.len() - 2;
    response.splice(
        end..end,
        *b"X-Powered-By: caf\xE9\r\nSet-Cookie: caf\xE9=1\r\n",
    );
    let archive = WarcBuilder::new().response(PAGE, DATE, &response).finish();

    let found = found_in(
        "values_empty_too_long_or_not_utf8_are_dropped",
        Format::Warc,
        &archive,
    );

    assert_eq!(found, [on_page(&[&format!("server:{longest}")]), seen(&[])]);
}

#[test]
fn pages_of_one_host_on_one_day_are_one_host_sighting() {
    let response = http_response(&[("Server", "nginx"), ("Set-Cookie", "sid=1")], "");
    let archive = WarcBuilder::new()
        .response("https://example.com/a", "2025-01-01T00:00:01Z", &response)
        .response("http://Example.com:80/b", "2025-01-01T23:59:59Z", &response)
        .response("https://example.com/a", "2025-01-02T00:00:00Z", &response)
        .response("https://example.org/", "2025-01-01T12:00:00Z", &response)
        .finish();

    let found = found_in(
        "pages_of_one_host_on_one_day_are_one_host_sighting",
        Format::Warc,
        &archive,
    );

    let sightings = [
        ("2025-01-01", "example.com"),
        ("2025-01-01", "example.org"),
        ("2025-01-02", "example.com"),
    ];
    assert_eq!(
        found,
        [
            seen(&[("server:nginx", &sightings)]),
            seen(&[("sid", &sightings)])
        ]
    );
}

#[test]
fn a_wat_record_gives_what_its_headers_hold() {
    let json = wat_json_with_headers(
        r#"{"Server":"nginx","Set-Cookie":["sid=1","lang=en"],"X-Powered-By":"Example"}"#,
    );
    let archive = WarcBuilder::new()
        .wat_metadata(PAGE, WAT_DATE, &json)
        .finish();

    let found = found_in(
        "a_wat_record_gives_what_its_headers_hold",
        Format::Wat,
        &archive,
    );

    assert_eq!(
        found,
        [
            on_page(&["server:nginx", "x-powered-by:Example"]),
            on_page(&["sid", "lang"])
        ]
    );
}

/// A Shard's Archives are parsed apart, and their Findings merged.
#[test]
fn merging_findings_unions_host_sightings() {
    let day_1: &[(&str, &str)] = &[("2025-01-01", "example.com")];
    let mut merged = Findings::empty(ArtifactKind::ServerBanner);
    merged.merge(Findings::HostSightings(seen(&[("server:a", day_1)])));
    merged.merge(Findings::HostSightings(seen(&[
        ("server:a", &[day_1[0], ("2025-01-02", "example.com")]),
        ("server:b", day_1),
    ])));

    assert_eq!(merged.len(), 2);
    assert_eq!(
        merged,
        Findings::HostSightings(seen(&[
            ("server:a", &[day_1[0], ("2025-01-02", "example.com")]),
            ("server:b", day_1),
        ]))
    );
}
