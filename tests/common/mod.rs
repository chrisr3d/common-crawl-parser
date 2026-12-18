// Shared helpers for the integration tests in `tests/`.
//
// ## Why `tests/common/mod.rs` and not `tests/common.rs`
//
// Cargo compiles every `.rs` file directly inside `tests/` as its own test
// crate. A `tests/common.rs` would become an extra test binary with zero
// tests in it. Files in subdirectories are not compiled on their own, so
// `tests/common/mod.rs` is only built when a test file pulls it in with
// `mod common;`.
//
// Integration tests see the crate exactly like an outside user does: only
// `pub` items, imported by crate name (`cc_extract::...`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
// Two traits named `Write`: `io::Write` lets `write!` target a `Vec<u8>`,
// `fmt::Write` lets it target a `String`. `as _` imports the second one's
// methods without binding its name, so the two don't clash.
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use cc_extract::store::Store;
use cc_extract::{
    ArtifactKind, CookieNameExtractor, CryptocurrencyExtractor, Extractor, FaviconExtractor,
    Findings, Format, HhhashExtractor, HostSighting, InlineFavicon, IpAddressExtractor,
    OnionEngine, OnionExtractor, ServerBannerExtractor, Shard, Sighting, TrackingIdExtractor,
    Transport, parse_archive,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// Building WARC Archives
// ---------------------------------------------------------------------------

/// Builds a gzipped WARC Archive in memory, one record at a time.
///
/// WAT and WET Archives are WARC files too, with other record types, so the
/// same builder makes them (`warcinfo`, then `metadata` or `conversion`
/// records).
///
/// Common Crawl compresses every record as its own gzip member and
/// concatenates the members into one `.warc.gz` file. A plain `GzDecoder`
/// stops after the first member; the parser must use `MultiGzDecoder` to see
/// every record. Building the fixture the same way means a reader that
/// forgets this only sees the first record, and the tests catch it.
///
/// The methods take `self` by value and return it (a *consuming builder*),
/// so a whole Archive reads as one chain of calls:
///
/// ```text
/// WarcBuilder::new().warcinfo(..).request(..).response(..).finish()
/// ```
pub struct WarcBuilder {
    archive: Vec<u8>,
    records_written: u32,
}

impl WarcBuilder {
    pub fn new() -> Self {
        Self {
            archive: Vec::new(),
            records_written: 0,
        }
    }

    /// Append one record, compressed as its own gzip member.
    ///
    /// `Content-Length` is computed from `block`, and every record gets a
    /// unique `WARC-Record-ID`, as the WARC format requires. `headers` are
    /// written after the others, as `(name, value)`.
    fn record(
        mut self,
        warc_type: &str,
        target_uri: Option<&str>,
        date: &str,
        content_type: &str,
        headers: &[(&str, &str)],
        block: &[u8],
    ) -> Self {
        self.records_written += 1;

        // `Vec<u8>` implements `io::Write`, so `write!` formats straight into
        // the byte buffer. Writing to a `Vec` cannot fail, hence `unwrap`.
        let mut record = Vec::new();
        write!(record, "WARC/1.0\r\n").unwrap();
        write!(record, "WARC-Type: {warc_type}\r\n").unwrap();
        write!(record, "WARC-Date: {date}\r\n").unwrap();
        write!(
            record,
            "WARC-Record-ID: <urn:uuid:00000000-0000-0000-0000-{:012}>\r\n",
            self.records_written
        )
        .unwrap();
        write!(record, "Content-Length: {}\r\n", block.len()).unwrap();
        write!(record, "Content-Type: {content_type}\r\n").unwrap();
        if let Some(uri) = target_uri {
            write!(record, "WARC-Target-URI: {uri}\r\n").unwrap();
        }
        for (name, value) in headers {
            write!(record, "{name}: {value}\r\n").unwrap();
        }
        record.extend_from_slice(b"\r\n");
        record.extend_from_slice(block);
        record.extend_from_slice(b"\r\n\r\n");

        self.archive.extend(gzip_member(&record));
        self
    }

    /// A `warcinfo` record: describes the Archive itself, has no target URI.
    pub fn warcinfo(self, date: &str, fields: &str) -> Self {
        self.record(
            "warcinfo",
            None,
            date,
            "application/warc-fields",
            &[],
            fields.as_bytes(),
        )
    }

    /// A `request` record: the HTTP request the crawler sent.
    pub fn request(self, target_uri: &str, date: &str, http_request: &str) -> Self {
        self.record(
            "request",
            Some(target_uri),
            date,
            "application/http; msgtype=request",
            &[],
            http_request.as_bytes(),
        )
    }

    /// A `response` record: the full HTTP response, headers and body.
    pub fn response(self, target_uri: &str, date: &str, http_response: &[u8]) -> Self {
        self.response_with(target_uri, date, &[], http_response)
    }

    /// A `response` record with these WARC `headers` besides the usual
    /// ones, such as the `WARC-Identified-Payload-Type` Common Crawl writes
    /// in CC-MAIN.
    pub fn response_with(
        self,
        target_uri: &str,
        date: &str,
        headers: &[(&str, &str)],
        http_response: &[u8],
    ) -> Self {
        self.record(
            "response",
            Some(target_uri),
            date,
            "application/http; msgtype=response",
            headers,
            http_response,
        )
    }

    /// A `metadata` record: crawler notes about the fetch.
    pub fn metadata(self, target_uri: &str, date: &str, fields: &str) -> Self {
        self.record(
            "metadata",
            Some(target_uri),
            date,
            "application/warc-fields",
            &[],
            fields.as_bytes(),
        )
    }

    /// A `conversion` record, as in WET Archives: the visible text of one
    /// HTML page.
    pub fn conversion(self, target_uri: &str, date: &str, text: &str) -> Self {
        self.record(
            "conversion",
            Some(target_uri),
            date,
            "text/plain",
            &[],
            text.as_bytes(),
        )
    }

    /// A `metadata` record as in WAT Archives: the JSON describing one record
    /// of the matching WARC Archive (`wat_json`). Its `WARC-Date` is when
    /// the WAT was generated, not when the page was crawled.
    pub fn wat_metadata(self, target_uri: &str, date: &str, json: &str) -> Self {
        self.record(
            "metadata",
            Some(target_uri),
            date,
            "application/json",
            &[],
            json.as_bytes(),
        )
    }

    /// The finished `.warc.gz` bytes.
    pub fn finish(self) -> Vec<u8> {
        self.archive
    }
}

/// `bytes` compressed as one gzip member: an Archive is a run of them, one
/// per record. A test builds a broken record with it, such as one cut short.
pub fn gzip_member(bytes: &[u8]) -> Vec<u8> {
    let mut member = GzEncoder::new(Vec::new(), Compression::default());
    member.write_all(bytes).unwrap();
    member.finish().unwrap()
}

/// Build an HTTP `200 OK` response: status line, `headers`, blank line,
/// `body`, given as text or as bytes in any encoding.
///
/// `&(impl AsRef<[u8]> + ?Sized)` borrows anything viewable as bytes:
/// `&str`, `&String`, `&[u8]`, `&Vec<u8>`. `?Sized` lets the borrowed type
/// be one of unknown size, such as `str` or `[u8]`, which only exist behind
/// a reference.
pub fn http_response(headers: &[(&str, &str)], body: &(impl AsRef<[u8]> + ?Sized)) -> Vec<u8> {
    let mut response = Vec::new();
    write!(response, "HTTP/1.1 200 OK\r\n").unwrap();
    for (name, value) in headers {
        write!(response, "{name}: {value}\r\n").unwrap();
    }
    write!(response, "\r\n").unwrap();
    response.extend_from_slice(body.as_ref());
    response
}

// ---------------------------------------------------------------------------
// Building WAT JSON
// ---------------------------------------------------------------------------

/// The JSON of the WAT record made from one WARC record of type `warc_type`
/// for `page_url`: its WARC headers in `Envelope.WARC-Header-Metadata` (the
/// crawl date among them) and what was read from its block,
/// `payload_metadata`.
///
/// Common Crawl writes it on one line, without whitespace, as
/// `Value::to_string` does.
pub fn wat_json(
    warc_type: &str,
    page_url: &str,
    crawl_date: &str,
    payload_metadata: Value,
) -> String {
    json!({
        "Envelope": {
            "Format": "WARC",
            "WARC-Header-Metadata": {
                "WARC-Type": warc_type,
                "WARC-Date": crawl_date,
                "WARC-Target-URI": page_url,
            },
            "Payload-Metadata": payload_metadata,
        }
    })
    .to_string()
}

/// The JSON of the WAT record made from a `response` record: its HTTP
/// headers, and for an HTML page the `HTML-Metadata` ia-web-commons parsed
/// from it (`{"Head": {"Link": .., "Metas": ..}, "Links": ..}`).
pub fn wat_response_json(
    page_url: &str,
    crawl_date: &str,
    http_headers: &[(&str, &str)],
    html_metadata: Option<Value>,
) -> String {
    let mut http_response = json!({
        "Response-Message": {"Version": "HTTP/1.1", "Status": "200", "Reason": "OK"},
        "Headers": headers_object(http_headers),
    });
    if let Some(html_metadata) = html_metadata {
        http_response["HTML-Metadata"] = html_metadata;
    }
    wat_json(
        "response",
        page_url,
        crawl_date,
        json!({
            "Actual-Content-Type": "application/http; msgtype=response",
            "HTTP-Response-Metadata": http_response,
        }),
    )
}

/// The JSON of the WAT record made from a `request` record: its HTTP
/// headers.
pub fn wat_request_json(page_url: &str, crawl_date: &str, http_headers: &[(&str, &str)]) -> String {
    wat_json(
        "request",
        page_url,
        crawl_date,
        json!({
            "Actual-Content-Type": "application/http; msgtype=request",
            "HTTP-Request-Metadata": {
                "Request-Message": {"Method": "GET", "Path": "/", "Version": "HTTP/1.1"},
                "Headers": headers_object(http_headers),
            },
        }),
    )
}

/// HTTP headers as WAT writes them: one JSON object, names as sent.
///
/// `serde_json::Map` implements `FromIterator<(String, Value)>`, so the
/// pairs `collect` straight into an object.
fn headers_object(headers: &[(&str, &str)]) -> Value {
    Value::Object(
        headers
            .iter()
            .map(|(name, value)| (name.to_string(), Value::from(*value)))
            .collect(),
    )
}

/// Write `bytes` to `<tmp>/<test_name>/<file_name>` and return the path.
///
/// `CARGO_TARGET_TMPDIR` is set by Cargo only when compiling integration
/// tests and benchmarks: a scratch directory inside `target/`. `env!` reads
/// it at compile time. Tests run in parallel threads, so each test gets its
/// own subdirectory: no two tests' files collide, and a test can list the
/// directory to see what a parse leaves next to the Archive.
pub fn write_archive(test_name: &str, file_name: &str, bytes: &[u8]) -> PathBuf {
    write_archives(test_name, &[(file_name, bytes)]).remove(0)
}

/// `bytes` on each Transport, by name, as `archive_name`: in a file of
/// `test_name`'s own for disk and mmap (`write_archive`).
pub fn on_every_transport(
    test_name: &str,
    archive_name: &str,
    bytes: &[u8],
) -> [(&'static str, Transport); 3] {
    let path = write_archive(test_name, archive_name, bytes);
    [
        ("disk", Transport::Disk(path.clone())),
        ("memory", Transport::Memory(bytes.to_vec())),
        ("mmap", Transport::Mmap(path)),
    ]
}

/// Write several Archives, such as one Shard's in each Format, to
/// `<tmp>/<test_name>/` and return their paths, in the same order.
///
/// `impl AsRef<[u8]>` accepts the bytes as a `Vec<u8>` or a `&[u8]`, so
/// `write_archive` passes its slice without copying it.
pub fn write_archives(test_name: &str, archives: &[(&str, impl AsRef<[u8]>)]) -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test_name);
    // Start clean: a previous aborted run may have left files behind.
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    archives
        .iter()
        .map(|(file_name, bytes)| {
            let path = dir.join(file_name);
            fs::write(&path, bytes).unwrap();
            path
        })
        .collect()
}

/// The names of the entries in `dir`, sorted: what a test expects a run to
/// have left there.
pub fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

// ---------------------------------------------------------------------------
// Parsing and comparing results
// ---------------------------------------------------------------------------

/// What one `parse_archive` run found, in a form that can be compared with
/// `==` and printed.
///
/// `BTreeMap` instead of `HashMap`: same equality, but `Debug` prints keys in
/// sorted order, so two failing runs print the same diff. `Default` is a
/// Snapshot of nothing found: a test names the maps it fills and takes the
/// others from it (`..Snapshot::default()`).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub onions: BTreeMap<String, Vec<Sighting>>,
    pub favicon_urls: BTreeMap<String, Vec<Sighting>>,
    pub tracking_ids: BTreeMap<String, Vec<Sighting>>,
    pub cryptocurrencies: BTreeMap<String, Vec<Sighting>>,
    pub server_banners: BTreeMap<String, BTreeSet<HostSighting>>,
    pub cookie_names: BTreeMap<String, BTreeSet<HostSighting>>,
    pub hhhashes: BTreeMap<String, BTreeSet<HostSighting>>,
    pub ip_addresses: BTreeMap<String, BTreeSet<HostSighting>>,
}

/// Parse one Archive in `format` with the extractor of every kind but
/// `inline-favicon` and collect what they found.
pub fn parse(
    transport: Transport,
    format: Format,
    shard: &Shard,
    onion_engine: OnionEngine,
) -> Snapshot {
    parse_together(vec![(transport, format)], shard, onion_engine)
}

/// Parse several Archives of one Shard with the same extractors and
/// collect what they found: the union of their Sightings, one per page, as
/// a Plan reading all of them gives.
pub fn parse_together(
    archives: Vec<(Transport, Format)>,
    shard: &Shard,
    onion_engine: OnionEngine,
) -> Snapshot {
    let mut extractors: Vec<Box<dyn Extractor>> = vec![
        Box::new(OnionExtractor::new(onion_engine)),
        Box::new(FaviconExtractor::new()),
        Box::new(TrackingIdExtractor::new()),
        Box::new(CryptocurrencyExtractor::new()),
        Box::new(ServerBannerExtractor::new()),
        Box::new(CookieNameExtractor::new()),
        Box::new(HhhashExtractor::new()),
        Box::new(IpAddressExtractor::new()),
    ];
    for (transport, format) in archives {
        parse_archive(transport, format, shard, &mut extractors)
            .unwrap_or_else(|e| panic!("parse failed: {e}"));
    }

    let mut snapshot = Snapshot::default();
    for extractor in extractors {
        let kind = extractor.kind();
        // Every kind is listed below: a new one makes each `match kind`
        // non-exhaustive, so the compiler asks where its results belong.
        match extractor.into_findings() {
            Findings::Sightings(found) => {
                let into = match kind {
                    ArtifactKind::Onion => &mut snapshot.onions,
                    ArtifactKind::Favicon => &mut snapshot.favicon_urls,
                    ArtifactKind::TrackingId => &mut snapshot.tracking_ids,
                    ArtifactKind::Cryptocurrency => &mut snapshot.cryptocurrencies,
                    ArtifactKind::InlineFavicon
                    | ArtifactKind::ServerBanner
                    | ArtifactKind::CookieName
                    | ArtifactKind::Hhhash
                    | ArtifactKind::IpAddress => unreachable!("{kind} finds another shape"),
                };
                into.extend(found);
            }
            Findings::HostSightings(found) => {
                let into = match kind {
                    ArtifactKind::ServerBanner => &mut snapshot.server_banners,
                    ArtifactKind::CookieName => &mut snapshot.cookie_names,
                    ArtifactKind::Hhhash => &mut snapshot.hhhashes,
                    ArtifactKind::IpAddress => &mut snapshot.ip_addresses,
                    ArtifactKind::Onion
                    | ArtifactKind::Favicon
                    | ArtifactKind::InlineFavicon
                    | ArtifactKind::TrackingId
                    | ArtifactKind::Cryptocurrency => unreachable!("{kind} finds another shape"),
                };
                into.extend(found);
            }
            // Only WARC serves it, so it can't be compared across Formats;
            // `tests/crawl_cli.rs` pins it.
            Findings::InlineFavicons(_) => unreachable!("no {kind} extractor is built above"),
        }
    }
    snapshot
}

/// Parse one Archive with every Transport and both onion engines.
///
/// The Format comes from the file name's suffix. The first entry,
/// `disk/memchr`, is the default and the reference `assert_all_agree`
/// compares the others against. The `memory` runs read the file only when
/// their turn comes, so a real ~1 GB Archive is held in RAM once at a time.
pub fn parse_with_every_combination(path: &Path) -> Vec<(String, Snapshot)> {
    let archive_name = path.file_name().unwrap().to_string_lossy();
    let shard = Shard::from_archive_name(&archive_name);
    let format = Format::from_archive_name(&archive_name)
        .unwrap_or_else(|| panic!("{archive_name} has no known Format suffix"));

    let mut results = Vec::new();
    for (engine, engine_name) in [
        (OnionEngine::Memchr, "memchr"),
        (OnionEngine::Regex, "regex"),
    ] {
        results.push(timed(format!("disk/{engine_name}"), || {
            parse(Transport::Disk(path.to_path_buf()), format, &shard, engine)
        }));
        results.push(timed(format!("memory/{engine_name}"), || {
            parse(
                Transport::Memory(fs::read(path).unwrap()),
                format,
                &shard,
                engine,
            )
        }));
        results.push(timed(format!("mmap/{engine_name}"), || {
            parse(Transport::Mmap(path.to_path_buf()), format, &shard, engine)
        }));
    }
    results
}

/// Run one parse, report its counts and duration on stderr.
///
/// The test harness captures stderr unless run with `-- --nocapture`.
fn timed(name: String, parse: impl FnOnce() -> Snapshot) -> (String, Snapshot) {
    let start = Instant::now();
    let snapshot = parse();
    eprintln!(
        "{name:>13}: {} onion(s), {} favicon URL(s), {} tracking id(s), {} cryptocurrency address(es), {} server banner(s), {} cookie name(s), {} header hash(es), {} IP address(es) in {:.1?}",
        snapshot.onions.len(),
        snapshot.favicon_urls.len(),
        snapshot.tracking_ids.len(),
        snapshot.cryptocurrencies.len(),
        snapshot.server_banners.len(),
        snapshot.cookie_names.len(),
        snapshot.hhhashes.len(),
        snapshot.ip_addresses.len(),
        start.elapsed()
    );
    (name, snapshot)
}

/// Panic unless every Snapshot equals the first one.
///
/// On a real Archive the maps hold tens of thousands of entries, so instead
/// of `assert_eq!` dumping all of them, the message lists only the first few
/// differing keys of each map.
pub fn assert_all_agree(results: &[(String, Snapshot)]) {
    let (reference_name, reference) = &results[0];
    let report: String = results[1..]
        .iter()
        .filter(|(_, snapshot)| snapshot != reference)
        .map(|(name, snapshot)| {
            let mut section = format!("`{name}` differs from `{reference_name}`:\n");
            for (field, expected, actual) in [
                ("onions", &reference.onions, &snapshot.onions),
                (
                    "favicon_urls",
                    &reference.favicon_urls,
                    &snapshot.favicon_urls,
                ),
                (
                    "tracking_ids",
                    &reference.tracking_ids,
                    &snapshot.tracking_ids,
                ),
                (
                    "cryptocurrencies",
                    &reference.cryptocurrencies,
                    &snapshot.cryptocurrencies,
                ),
            ] {
                diff_map(field, expected, actual, &mut section);
            }
            for (field, expected, actual) in [
                (
                    "server_banners",
                    &reference.server_banners,
                    &snapshot.server_banners,
                ),
                (
                    "cookie_names",
                    &reference.cookie_names,
                    &snapshot.cookie_names,
                ),
                ("hhhashes", &reference.hhhashes, &snapshot.hhhashes),
                (
                    "ip_addresses",
                    &reference.ip_addresses,
                    &snapshot.ip_addresses,
                ),
            ] {
                diff_map(field, expected, actual, &mut section);
            }
            section
        })
        .collect();
    assert!(report.is_empty(), "parse runs disagree:\n{report}");
}

/// How many differing keys per map `assert_all_agree` prints.
const MAX_EXAMPLES: usize = 5;

/// Append the keys whose sightings differ between `expected` and `actual`.
fn diff_map<S: Debug + PartialEq>(
    field: &str,
    expected: &BTreeMap<String, S>,
    actual: &BTreeMap<String, S>,
    out: &mut String,
) {
    let keys: BTreeSet<&String> = expected.keys().chain(actual.keys()).collect();
    let differing: Vec<&String> = keys
        .into_iter()
        .filter(|key| expected.get(*key) != actual.get(*key))
        .collect();

    // `writeln!` into a `String` (via `fmt::Write`) cannot fail, hence `unwrap`.
    for key in differing.iter().take(MAX_EXAMPLES) {
        writeln!(
            out,
            "  {field} {key}\n    expected: {}\n    actual:   {}",
            shorten(&expected.get(*key)),
            shorten(&actual.get(*key)),
        )
        .unwrap();
    }
    if differing.len() > MAX_EXAMPLES {
        writeln!(
            out,
            "  ... and {} more differing {field} key(s)",
            differing.len() - MAX_EXAMPLES
        )
        .unwrap();
    }
}

/// Longest `Debug` text `shorten` keeps (a popular favicon has thousands of
/// Sightings).
const MAX_DEBUG_CHARS: usize = 200;

/// `Debug`-format a value, cut to `MAX_DEBUG_CHARS` characters.
fn shorten(value: &impl Debug) -> String {
    let text = format!("{value:?}");
    if text.chars().count() <= MAX_DEBUG_CHARS {
        text
    } else {
        text.chars().take(MAX_DEBUG_CHARS).collect::<String>() + "..."
    }
}

// ---------------------------------------------------------------------------
// Reading results back from a store
// ---------------------------------------------------------------------------

/// Every Artifact of `kind` in `store`, with its Sightings, read back from
/// the store's keys:
///
/// - `artifacts:<kind>` lists the Artifacts;
///
/// for a kind with Page Sightings,
///
/// - `<kind>:<artifact>` lists the ids of the Pages each was seen on;
/// - `page:<id>` holds a Page's `page_url`, `date` and `shard`;
/// - `page:<id>:<kind>` lists the Page's Artifacts, checked to agree;
/// - `image:<sha256>` describes an inline favicon: `media_type`, `mmh3`,
///   `sha1`, `md5`;
/// - `mmh3:<value>`, `sha1:<hex>`, `md5:<hex>` list the SHA-256s of the
///   images with that hash, checked to hold the inline favicon's;
///
/// for a kind with Host Sightings,
///
/// - `<kind>:<artifact>` lists the days and Hosts, `<day> <host>`;
/// - `host:<host>:<kind>` lists the Host's Artifacts, `<day> <artifact>`,
///   checked to agree.
///
/// The layout is written out here rather than taken from the library, so a
/// change to it fails the tests: consumers of the store read these keys.
///
/// Sightings come `normalized`, and inline favicons without their bytes:
/// the store keeps none.
pub async fn findings_in(store: &mut impl Store, kind: ArtifactKind) -> Findings {
    let mut findings = Findings::empty(kind);
    for artifact in store.members(&format!("artifacts:{kind}")).await.unwrap() {
        if let Findings::HostSightings(map) = &mut findings {
            let sightings = host_sightings_in(store, kind, &artifact).await;
            map.insert(artifact, sightings);
            continue;
        }
        let mut sightings = Vec::new();
        for id in store.members(&format!("{kind}:{artifact}")).await.unwrap() {
            let on_page = store.members(&format!("page:{id}:{kind}")).await.unwrap();
            assert!(
                on_page.contains(&artifact),
                "page:{id}:{kind} doesn't list {artifact}"
            );
            let page = store.fields(&format!("page:{id}")).await.unwrap();
            sightings.push(Sighting {
                page_url: page["page_url"].clone(),
                date: page["date"].clone(),
                shard: Shard::from_archive_name(&page["shard"]),
            });
        }
        match &mut findings {
            Findings::Sightings(map) => {
                map.insert(artifact, sightings);
            }
            Findings::InlineFavicons(map) => {
                let image = store.fields(&format!("image:{artifact}")).await.unwrap();
                for hash in ["mmh3", "sha1", "md5"] {
                    let index = format!("{hash}:{}", image[hash]);
                    let images = store.members(&index).await.unwrap();
                    assert!(
                        images.contains(&artifact),
                        "{index} doesn't list {artifact}"
                    );
                }
                let favicon = InlineFavicon {
                    mmh3: image["mmh3"].parse().unwrap(),
                    sha1: image["sha1"].clone(),
                    md5: image["md5"].clone(),
                    media_type: image["media_type"].clone(),
                    bytes: Vec::new(),
                    sightings,
                };
                map.insert(artifact, favicon);
            }
            Findings::HostSightings(_) => unreachable!("read above"),
        }
    }
    normalized(findings)
}

/// The Host Sightings of `artifact` in `store`, each checked to be in its
/// Host's set too.
async fn host_sightings_in(
    store: &mut impl Store,
    kind: ArtifactKind,
    artifact: &str,
) -> BTreeSet<HostSighting> {
    let mut sightings = BTreeSet::new();
    for member in store.members(&format!("{kind}:{artifact}")).await.unwrap() {
        let (day, host) = member.split_once(' ').unwrap();
        let on_host = store.members(&format!("host:{host}:{kind}")).await.unwrap();
        assert!(
            on_host.contains(&format!("{day} {artifact}")),
            "host:{host}:{kind} doesn't list {artifact} on {day}"
        );
        sightings.insert(HostSighting {
            day: day.to_string(),
            host: host.to_string(),
        });
    }
    sightings
}

/// `findings` in the form `findings_in` reads them back: each Artifact's
/// Page Sightings sorted by Shard, then page URL (a set has no order), and
/// inline favicons without their bytes.
pub fn normalized(mut findings: Findings) -> Findings {
    let sort = |sightings: &mut Vec<Sighting>| {
        sightings.sort_by_key(|sighting| (sighting.shard.to_string(), sighting.page_url.clone()));
    };
    match &mut findings {
        Findings::Sightings(map) => map.values_mut().for_each(sort),
        Findings::InlineFavicons(map) => {
            for favicon in map.values_mut() {
                sort(&mut favicon.sightings);
                favicon.bytes.clear();
            }
        }
        // Sorted already: a `BTreeSet`.
        Findings::HostSightings(_) => {}
    }
    findings
}
