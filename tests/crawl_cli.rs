// End-to-end tests of the `cc-extract` binary.
//
// The crawl pipeline (which kinds run on which Shard, when results are
// saved and marked) lives in `main.rs`, so these tests run the compiled
// binary the way a user does. Cargo builds the package's binaries before
// its integration tests and passes each one's path to them at compile time
// as `CARGO_BIN_EXE_<name>`.
//
// No network: the binary skips downloading an Archive that is already in
// `download/` under its working directory. Each test puts the fixture there
// and runs the binary from a scratch directory of its own.
//
// ## A throwaway kvrocks
//
// The crawl writes its results to a kvrocks store. The tests that run a
// crawl to the end need one, named by `CC_EXTRACT_TEST_KVROCKS` (a Unix
// socket path or a `redis://host:port` URL), and are skipped, with a message
// on stderr, when it is not set. Each of them empties the store first
// (`FLUSHDB`): the variable must name a throwaway instance, never a store
// holding results. They take turns, as they share it. If the store needs
// a password, `CC_EXTRACT_KVROCKS_PASSWORD` holds it, for the tests and the
// binary alike.
//
// The tests that stop at start-up pass a socket nothing listens on instead:
// they never reach a store.
//
// One test here doesn't run the binary: the store's reconnection after the
// server drops its connection, which a crawl can't time. It needs the same
// throwaway kvrocks, and takes its turn like the others.

// Each test crate compiles its own copy of `common` and uses only part of
// it; `allow` silences the dead-code warnings for the rest.
#[allow(dead_code)]
mod common;

use std::collections::{BTreeSet, HashMap};
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};

use cc_extract::inline_favicon::sha256_hex;
use cc_extract::store::{PASSWORD_VARIABLE, Store, StoreResult, Write as StoreWrite};
use cc_extract::{
    ArtifactKind, Findings, InlineFavicon, KvrocksStore, Shard, Sighting, StoreAddress,
};
use common::{WarcBuilder, file_names, findings_in, http_response, normalized, wat_response_json};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::json;

/// File names of the fixture Shard's Archives, one per Format.
const WARC_NAME: &str = "CC-MAIN-20250101000000-20250101010101-00000.warc.gz";
const WAT_NAME: &str = "CC-MAIN-20250101000000-20250101010101-00000.warc.wat.gz";
const WET_NAME: &str = "CC-MAIN-20250101000000-20250101010101-00000.warc.wet.gz";

/// The Shard the fixture Archives belong to.
const SHARD: &str = "CC-MAIN-20250101000000-20250101010101-00000";

/// The paths file line for the fixture: its WARC Archive, from which the
/// binary derives the others' paths. Only the file names are used: the
/// Archives a test needs are already in `download/`.
const ARCHIVE_URI: &str = "crawl-data/CC-MAIN-2025-01/segments/1735000000000.00/warc/\
                           CC-MAIN-20250101000000-20250101010101-00000.warc.gz";

/// The fixture's one page.
const PAGE: &str = "https://example.com/";
const DATE: &str = "2025-01-01T00:00:01Z";
/// v3, in the page's `Onion-Location` HTTP header: kept by WAT.
const HEADER_ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
/// v3, in the page's text: kept by WET.
const TEXT_ONION: &str = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";

/// The page as a WARC Archive: one HTML page with two onions and one
/// declared favicon.
fn warc_archive() -> Vec<u8> {
    let page = format!(
        r#"<html><head><link rel="icon" href="/icon.png"></head>
<body>Mirror: {TEXT_ONION}</body></html>"#
    );
    let onion_location = format!("http://{HEADER_ONION}/");
    let headers = [
        ("Content-Type", "text/html"),
        ("Onion-Location", &onion_location),
    ];
    WarcBuilder::new()
        .response(PAGE, DATE, &http_response(&headers, &page))
        .finish()
}

/// The same page as a WAT Archive: its headers and `<head>` tags.
fn wat_archive() -> Vec<u8> {
    let onion_location = format!("http://{HEADER_ONION}/");
    let headers = [
        ("Content-Type", "text/html"),
        ("Onion-Location", &onion_location),
    ];
    let html_metadata = json!({
        "Head": {"Link": [{"path": "LINK@/href", "url": "/icon.png", "rel": "icon"}]},
        "Links": [],
    });
    let json = wat_response_json(PAGE, DATE, &headers, Some(html_metadata));
    WarcBuilder::new()
        .wat_metadata(PAGE, "2025-01-09T00:00:00Z", &json)
        .finish()
}

/// The same page as a WET Archive: its text.
fn wet_archive() -> Vec<u8> {
    WarcBuilder::new()
        .conversion(PAGE, DATE, &format!("Mirror: {TEXT_ONION}\n"))
        .finish()
}

/// A 1×1 PNG in base64, as a page embeds it. At 96 characters, it fills
/// more than one of the 76-character lines Shodan's hash is computed on.
const PNG_BASE64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP4z8DwHwAFAAH/VscvDQAAAABJRU5ErkJggg==";
/// The same PNG, decoded (`base64 -d | xxd -i`).
const PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0xda, 0x63, 0xf8, 0xcf, 0xc0, 0xf0,
    0x1f, 0x00, 0x05, 0x00, 0x01, 0xff, 0x56, 0xc7, 0x2f, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
];
/// The PNG's SHA-256, by Python's `hashlib.sha256(png).hexdigest()`.
const PNG_SHA256: &str = "49e1dad481e94dfab7c9573a9a81d56aa2ca629fe15a3f7a910aa4f47601c00d";
/// The PNG's Shodan favicon hash, by Python's
/// `mmh3.hash(codecs.encode(png, "base64"))`.
const PNG_MMH3: i32 = 1_932_519_735;
/// The PNG's SHA-1 and MD5, by `shasum -a 1` and `md5`.
const PNG_SHA1: &str = "7679eec1d792d130b56cc3a3d9c55a750600ac64";
const PNG_MD5: &str = "340680474585d738bda590f1675a0f46";

/// A second page, embedding the same PNG as the first.
const OTHER_PAGE: &str = "https://example.org/";
const OTHER_DATE: &str = "2025-01-01T00:00:02Z";

/// Two pages embedding the same PNG as a `data:` URI, the second with its
/// base64 cut over two lines; the first also mentions an onion.
fn inline_favicon_warc_archive() -> Vec<u8> {
    let page = format!(
        r#"<html><head><link rel="icon" href="data:image/png;base64,{PNG_BASE64}"></head>
<body>Mirror: {TEXT_ONION}</body></html>"#
    );
    let (start, end) = PNG_BASE64.split_at(40);
    let other_page = format!(
        r#"<html><head><link rel="shortcut icon" href="data:image/png;base64,{start}
{end}"></head></html>"#
    );
    let headers = [("Content-Type", "text/html")];
    WarcBuilder::new()
        .response(PAGE, DATE, &http_response(&headers, &page))
        .response(
            OTHER_PAGE,
            OTHER_DATE,
            &http_response(&headers, &other_page),
        )
        .finish()
}

/// What a crawl of the fixture finds for each kind (in `ArtifactKind::all`
/// order), whichever Formats it reads.
fn expected_sightings() -> Vec<Findings> {
    let on_page = || {
        vec![Sighting {
            page_url: PAGE.to_string(),
            date: DATE.to_string(),
            shard: Shard::from_archive_name(SHARD),
        }]
    };
    vec![
        Findings::Sightings(HashMap::from([
            (HEADER_ONION.to_string(), on_page()),
            (TEXT_ONION.to_string(), on_page()),
        ])),
        Findings::Sightings(HashMap::from([(
            "https://example.com/icon.png".to_string(),
            on_page(),
        )])),
        // None of the other kinds on the page.
        Findings::empty(ArtifactKind::InlineFavicon),
        Findings::empty(ArtifactKind::TrackingId),
        Findings::empty(ArtifactKind::Cryptocurrency),
        Findings::empty(ArtifactKind::ServerBanner),
        Findings::empty(ArtifactKind::CookieName),
        Findings::empty(ArtifactKind::Hhhash),
        Findings::empty(ArtifactKind::IpAddress),
    ]
}

/// A fresh working directory for `test_name`: `archives` in `download/`
/// and a `warc.paths` file listing the fixture Shard.
fn workspace(test_name: &str, archives: &[(&str, Vec<u8>)]) -> PathBuf {
    workspace_listing(test_name, archives, &[ARCHIVE_URI.to_string()])
}

/// A fresh working directory for `test_name`: `archives` in `download/`
/// and a `warc.paths` file listing `paths`.
fn workspace_listing(test_name: &str, archives: &[(&str, Vec<u8>)], paths: &[String]) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test_name);
    // Start clean: a previous aborted run may have left files behind.
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("download")).unwrap();
    for (file_name, bytes) in archives {
        fs::write(dir.join("download").join(file_name), bytes).unwrap();
    }
    let lines: String = paths.iter().map(|path| format!("{path}\n")).collect();
    fs::write(dir.join("warc.paths"), lines).unwrap();
    dir
}

/// Shard `n` of the fixture's Crawl (the fixture Shard is 0), and the
/// file name and paths file line of its WARC Archive.
fn nth_shard(n: u32) -> (String, String, String) {
    let shard = SHARD.replace("-00000", &format!("-{n:05}"));
    let warc_name = format!("{shard}.warc.gz");
    let uri = ARCHIVE_URI.replace(WARC_NAME, &warc_name);
    (shard, warc_name, uri)
}

// ---------------------------------------------------------------------------
// The test store
// ---------------------------------------------------------------------------

/// The variable naming the kvrocks the crawl tests write to. Each test
/// empties that store first.
const TEST_STORE_VARIABLE: &str = "CC_EXTRACT_TEST_KVROCKS";

/// Held by the test using the store: the others wait for it.
static STORE_TURN: Mutex<()> = Mutex::new(());

/// The kvrocks named by `TEST_STORE_VARIABLE`, emptied, for one test.
struct TestStore {
    address: StoreAddress,
    /// Store calls are async: each runs to its end on this runtime, the
    /// binary in between.
    runtime: tokio::runtime::Runtime,
    /// The test's turn, given back when it ends.
    _turn: MutexGuard<'static, ()>,
}

impl TestStore {
    /// The test store, emptied, once the tests before have finished with
    /// it; `None`, saying so on stderr, if `TEST_STORE_VARIABLE` is not set.
    fn take(test_name: &str) -> Option<Self> {
        let Ok(address) = env::var(TEST_STORE_VARIABLE) else {
            eprintln!(
                "{test_name}: skipped, set {TEST_STORE_VARIABLE} to the socket path or \
                 redis://host:port URL of a throwaway kvrocks to run it"
            );
            return None;
        };
        // A test failing while it holds the turn *poisons* the mutex; the
        // next test empties the store anyway, so it takes the turn as is.
        let turn = STORE_TURN.lock().unwrap_or_else(PoisonError::into_inner);
        let store = TestStore {
            address: address.parse().unwrap(),
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
            _turn: turn,
        };
        store.command(&["FLUSHDB"]);
        Some(store)
    }

    /// Run `command` (its name, then its arguments) on the store directly,
    /// past the crawl's own writes.
    fn command(&self, command: &[&str]) {
        self.runtime.block_on(async {
            let mut connection = self.connection().await;
            let mut cmd = redis::cmd(command[0]);
            cmd.arg(&command[1..]);
            cmd.query_async::<()>(&mut connection).await.unwrap();
        });
    }

    /// The id of a new connection to the store, and the ids of every
    /// connection the store has open, that one included (`CLIENT ID`,
    /// `CLIENT LIST`).
    fn client_ids(&self) -> (String, BTreeSet<String>) {
        self.runtime.block_on(async {
            let mut connection = self.connection().await;
            let own: i64 = redis::cmd("CLIENT")
                .arg("ID")
                .query_async(&mut connection)
                .await
                .unwrap();
            // One line per connection: `id=3 addr=… cmd=…`.
            let list: String = redis::cmd("CLIENT")
                .arg("LIST")
                .query_async(&mut connection)
                .await
                .unwrap();
            let all = list
                .lines()
                .filter_map(|line| line.split(' ').find_map(|field| field.strip_prefix("id=")))
                .map(str::to_string)
                .collect();
            (own.to_string(), all)
        })
    }

    /// A plain connection to the store, past `KvrocksStore`.
    async fn connection(&self) -> redis::aio::MultiplexedConnection {
        let password = env::var(PASSWORD_VARIABLE).ok();
        let client = self.address.client(password).unwrap();
        client.get_multiplexed_async_connection().await.unwrap()
    }

    /// The store, as the crawl connects to it.
    fn connect(&self) -> KvrocksStore {
        let password = env::var(PASSWORD_VARIABLE).ok();
        self.runtime
            .block_on(KvrocksStore::connect(&self.address, password))
            .unwrap()
    }

    /// What `read` gives on a connection to the store.
    fn read<T>(&self, read: impl AsyncFnOnce(&mut KvrocksStore) -> T) -> T {
        let mut store = self.connect();
        self.runtime.block_on(read(&mut store))
    }

    /// Write `member` to the set `reconnected` through `store`.
    fn add_through(&self, store: &mut KvrocksStore, member: &str) -> StoreResult<Vec<bool>> {
        let write = StoreWrite::SetAdd {
            key: "reconnected".to_string(),
            member: member.to_string(),
        };
        self.runtime.block_on(store.write(&[write]))
    }

    /// The members of the set at `key`, sorted.
    fn members(&self, key: &str) -> BTreeSet<String> {
        self.read(async |store| store.members(key).await.unwrap())
            .into_iter()
            .collect()
    }

    /// The fields of the hash at `key`.
    fn fields(&self, key: &str) -> HashMap<String, String> {
        self.read(async |store| store.fields(key).await.unwrap())
    }

    /// What the runs so far left in the store: every kind's Sightings (in
    /// `ArtifactKind::all` order), and the done pairs, sorted.
    fn state(&self) -> (Vec<Findings>, Vec<String>) {
        let findings = self.read(async |store| {
            let mut findings = Vec::new();
            for &kind in ArtifactKind::all() {
                findings.push(findings_in(store, kind).await);
            }
            findings
        });
        (findings, self.members("processed").into_iter().collect())
    }
}

/// The binary, set to run in `workspace` on its `warc.paths`.
fn cc_extract(workspace: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cc-extract"));
    command.current_dir(workspace).arg("warc.paths");
    command
}

/// The binary, set to run in `workspace` on its `warc.paths`, writing to
/// `store`.
fn cc_extract_into(store: &TestStore, workspace: &Path) -> Command {
    let mut command = cc_extract(workspace);
    command.args(["--kvrocks", &store.address.to_string(), "--jobs", "1"]);
    command
}

/// Run the binary in `workspace` on its `warc.paths` with `args`, writing
/// to `store`, and return what it printed on stderr. Panics if it fails.
fn crawl(store: &TestStore, workspace: &Path, args: &[&str]) -> String {
    let output = cc_extract_into(store, workspace)
        .args(args)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "cc-extract failed:\n{stderr}");
    stderr
}

/// A socket path in `workspace` nothing listens on: a run given it stops
/// at start-up, if it gets as far as the store, without touching any.
fn no_store(workspace: &Path) -> String {
    workspace
        .join("no-store.sock")
        .to_str()
        .unwrap()
        .to_string()
}

/// The id the store gives the Page `page_url` in the fixture Shard: the
/// first 16 bytes of the SHA-256 of `"<shard> <page_url>"`, in hex.
fn page_id(page_url: &str) -> String {
    sha256_hex(format!("{SHARD} {page_url}").as_bytes())[..32].to_string()
}

/// Where `--save-images images` puts the fixture PNG, under a workspace:
/// `images/<first two hex digits of its SHA-256>/<SHA-256>`.
fn saved_png(workspace: &Path) -> PathBuf {
    workspace
        .join("images")
        .join(&PNG_SHA256[..2])
        .join(PNG_SHA256)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// A kind added later runs alone on a Shard already done for the
/// others, and ends up with the same store as asking for every kind at once.
///
/// Every run reads WARC, the default for both kinds: the test is about
/// kinds, not Formats.
#[test]
fn adding_a_kind_later_runs_only_that_kind() {
    let Some(store) = TestStore::take("adding_a_kind_later_runs_only_that_kind") else {
        return;
    };
    let dir = workspace(
        "adding_a_kind_later_runs_only_that_kind",
        &[(WARC_NAME, warc_archive())],
    );

    crawl(&store, &dir, &["-e", "onion"]);
    let second_run = crawl(&store, &dir, &["-e", "onion,favicon"]);
    let stepwise = store.state();
    store.command(&["FLUSHDB"]);
    crawl(&store, &dir, &["-e", "onion,favicon"]);

    assert!(
        second_run.contains(&format!("{SHARD}: extracting favicon from warc\n")),
        "second run should extract favicon only:\n{second_run}"
    );
    assert_eq!(stepwise, store.state());
    // The fixture's onions and favicon really were found.
    assert_eq!(stepwise.0, expected_sightings());
}

/// On CC-MAIN, `onion` and `favicon` read WARC, the Format finding the
/// most, by default and inside `--formats warc,wat` alike: the WAT and WET
/// Archives are not in `download/`, and fetching them would fail the run.
///
/// The results are in the store only: no results file is written where
/// the crawl runs.
#[test]
fn default_kinds_read_warc() {
    let Some(store) = TestStore::take("default_kinds_read_warc") else {
        return;
    };
    let dir = workspace("default_kinds_read_warc", &[(WARC_NAME, warc_archive())]);

    for args in [&[][..], &["--formats", "warc,wat"]] {
        store.command(&["FLUSHDB"]);
        let stderr = crawl(&store, &dir, args);

        assert!(
            stderr.contains(&format!("{SHARD}: extracting onion,favicon from warc\n")),
            "the Plan should be WARC with {args:?}:\n{stderr}"
        );
        assert_eq!(
            store.state(),
            (
                expected_sightings(),
                vec![format!("{SHARD} favicon"), format!("{SHARD} onion")]
            ),
            "{args:?}"
        );
    }
    assert!(!dir.join("output").exists());
    let json_files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    assert!(json_files.is_empty(), "{json_files:?}");
}

/// Inside `--formats wat,wet`, `onion` reads both, derived from the WARC
/// paths file line, and gives what WARC gives; `favicon` reads WAT only.
#[test]
fn inside_wat_and_wet_onion_reads_both_and_favicon_wat() {
    let test_name = "inside_wat_and_wet_onion_reads_both_and_favicon_wat";
    let Some(store) = TestStore::take(test_name) else {
        return;
    };
    let dir = workspace(
        test_name,
        &[(WAT_NAME, wat_archive()), (WET_NAME, wet_archive())],
    );

    let stderr = crawl(&store, &dir, &["--formats", "wat,wet"]);

    assert!(
        stderr.contains(&format!("{SHARD}: extracting onion,favicon from wat,wet\n")),
        "the Plan should be WAT + WET:\n{stderr}"
    );
    assert_eq!(
        store.state(),
        (
            expected_sightings(),
            vec![format!("{SHARD} favicon"), format!("{SHARD} onion")]
        )
    );
}

/// `favicon` alone inside `--formats wat,wet` reads only WAT: the WET
/// Archive is not in `download/` either.
#[test]
fn favicon_alone_reads_only_wat() {
    let Some(store) = TestStore::take("favicon_alone_reads_only_wat") else {
        return;
    };
    let dir = workspace("favicon_alone_reads_only_wat", &[(WAT_NAME, wat_archive())]);

    let stderr = crawl(&store, &dir, &["-e", "favicon", "--formats", "wat,wet"]);

    assert!(
        stderr.contains(&format!("{SHARD}: extracting favicon from wat\n")),
        "the Plan should be WAT:\n{stderr}"
    );
    // `expected_sightings` lists the kinds in `ArtifactKind::all` order.
    let mut expected = expected_sightings();
    expected[0] = Findings::empty(ArtifactKind::Onion);
    assert_eq!(store.state(), (expected, vec![format!("{SHARD} favicon")]));
}

/// Two kinds added to a Shard already done for another: one pass finds both,
/// each is stored under its own keys and marked done on its own.
#[test]
fn tracking_ids_and_cryptocurrency_addresses_are_stored_by_kind() {
    let test_name = "tracking_ids_and_cryptocurrency_addresses_are_stored_by_kind";
    let Some(store) = TestStore::take(test_name) else {
        return;
    };
    let address = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    let page = format!("<script>loadTags('GTM-AB12CD3')</script><p>Donate: {address}</p>");
    let archive = WarcBuilder::new()
        .response(
            PAGE,
            DATE,
            &http_response(&[("Content-Type", "text/html")], &page),
        )
        .finish();
    let dir = workspace(test_name, &[(WARC_NAME, archive)]);
    crawl(&store, &dir, &["-e", "onion"]);

    let stderr = crawl(&store, &dir, &["-e", "onion,tracking-id,cryptocurrency"]);

    assert!(
        stderr.contains(&format!(
            "{SHARD}: extracting tracking-id,cryptocurrency from warc\n"
        )),
        "only the new kinds are left to do:\n{stderr}"
    );
    let set = |members: &[String]| members.iter().cloned().collect::<BTreeSet<String>>();
    assert_eq!(
        store.members("artifacts:tracking-id"),
        set(&["GTM-AB12CD3".to_string()])
    );
    assert_eq!(
        store.members("artifacts:cryptocurrency"),
        set(&[format!("bitcoin:{address}")])
    );
    let on_pages = store.members(&format!("cryptocurrency:bitcoin:{address}"));
    assert_eq!(on_pages, store.members("tracking-id:GTM-AB12CD3"));
    assert_eq!(on_pages.len(), 1, "one Page holds both");
    assert_eq!(
        store.members("processed"),
        set(&["onion", "tracking-id", "cryptocurrency"].map(|kind| format!("{SHARD} {kind}")))
    );
}

/// A kind describing the server, requested beside one found in pages: one
/// pass finds both, two pages of a Host giving one Host Sighting, and each is
/// stored in its own shape and marked done on its own.
#[test]
fn server_banners_are_stored_by_host_beside_onions() {
    let test_name = "server_banners_are_stored_by_host_beside_onions";
    let Some(store) = TestStore::take(test_name) else {
        return;
    };
    let headers = [
        ("Content-Type", "text/html"),
        ("Server", "Example/1.0 (Unix)"),
    ];
    let page = format!("<p>Mirror: {TEXT_ONION}</p>");
    let archive = WarcBuilder::new()
        .response(PAGE, DATE, &http_response(&headers, &page))
        .response(
            "https://example.com/other",
            "2025-01-01T00:00:02Z",
            &http_response(&headers, "<p>No mirror</p>"),
        )
        .finish();
    let dir = workspace(test_name, &[(WARC_NAME, archive)]);

    let stderr = crawl(&store, &dir, &["-e", "onion,server-banner"]);

    assert!(
        stderr.contains(&format!(
            "{SHARD}: extracting onion,server-banner from warc\n"
        )),
        "one Plan should serve both:\n{stderr}"
    );
    let set = |members: &[String]| members.iter().cloned().collect::<BTreeSet<String>>();
    assert_eq!(
        store.members(&format!("onion:{TEXT_ONION}")),
        set(&[page_id(PAGE)])
    );
    assert_eq!(
        store.members("server-banner:server:Example/1.0 (Unix)"),
        set(&["2025-01-01 example.com".to_string()])
    );
    assert_eq!(
        store.members("host:example.com:server-banner"),
        set(&["2025-01-01 server:Example/1.0 (Unix)".to_string()])
    );
    assert_eq!(
        store.members("processed"),
        set(&["onion", "server-banner"].map(|kind| format!("{SHARD} {kind}")))
    );
}

/// The exit status of a run that went to the end but left some (Shard, kind)
/// pairs undone: re-running the same command retries them.
const EXIT_UNDONE: i32 = 3;

/// The exit status of a run that went to the end with nothing to retry,
/// but some pairs given up: their Archives failed the same way on 3 runs.
const EXIT_GIVEN_UP: i32 = 4;

/// Run the binary in `workspace` on its `warc.paths` with `args`, writing
/// to `store`; returns its exit status and what it printed on stderr.
fn run(store: &TestStore, workspace: &Path, args: &[&str]) -> (Option<i32>, String) {
    let output = cc_extract_into(store, workspace)
        .args(args)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (output.status.code(), stderr)
}

/// An Archive that fails to parse leaves the kinds reading it undone, and
/// the run, which goes on to the end, exits with `EXIT_UNDONE`. Here, inside
/// `--formats wat,wet`, the WET Archive isn't gzip: `onion` (WAT + WET) is
/// left undone, `favicon` (WAT only) is done.
#[test]
fn an_archive_failing_to_parse_exits_undone() {
    let Some(store) = TestStore::take("an_archive_failing_to_parse_exits_undone") else {
        return;
    };
    let dir = workspace(
        "an_archive_failing_to_parse_exits_undone",
        &[(WAT_NAME, wat_archive()), (WET_NAME, b"not gzip".to_vec())],
    );

    let output = cc_extract_into(&store, &dir)
        .args(["--formats", "wat,wet"])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(EXIT_UNDONE),
        "cc-extract should exit undone:\n{stderr}"
    );
    assert!(
        stderr.contains("Summary: 0 processed, 0 skipped, 1 failed"),
        "the summary should count the Shard as failed:\n{stderr}"
    );
    assert_eq!(store.state().1, [format!("{SHARD} favicon")]);
}

/// A kind whose Sightings can't be written to the store is left undone too.
/// The write fails because the fixture favicon's key, where the crawl adds
/// the Page to a set, already holds a string.
#[test]
fn a_failed_store_write_exits_undone() {
    let Some(store) = TestStore::take("a_failed_store_write_exits_undone") else {
        return;
    };
    let dir = workspace(
        "a_failed_store_write_exits_undone",
        &[(WARC_NAME, warc_archive())],
    );
    store.command(&["SET", "favicon:https://example.com/icon.png", "not a set"]);

    let output = cc_extract_into(&store, &dir)
        .args(["-e", "favicon"])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(EXIT_UNDONE),
        "cc-extract should exit undone:\n{stderr}"
    );
    assert!(
        stderr.contains("Summary: 0 processed, 0 skipped, 1 failed"),
        "the summary should count the Shard as failed:\n{stderr}"
    );
    assert!(store.members("processed").is_empty());
    // The store may work again on the next run: nothing counts toward
    // giving the Archive up.
    assert!(store.members("failures").is_empty());
}

/// A store that can't be reached stops the run at start-up, naming it,
/// before anything is downloaded: here the fixture Archive is not in
/// `download/`, and nothing may appear there.
#[test]
fn an_unreachable_store_stops_the_run() {
    let dir = workspace("an_unreachable_store_stops_the_run", &[]);
    let socket = no_store(&dir);

    let output = cc_extract(&dir)
        .args(["--kvrocks", &socket])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "cc-extract should fail:\n{stderr}"
    );
    assert!(
        stderr.contains(&format!("cannot reach the store at {socket}")),
        "the message should name the socket:\n{stderr}"
    );
    assert_eq!(fs::read_dir(dir.join("download")).unwrap().count(), 0);
}

/// A store connection the server drops is opened again: the write that
/// finds it gone may fail, the next one goes through. Without that, one
/// dropped connection (a network fault, the store restarted) would fail
/// every write of the rest of a run. Not a run of the binary: the test
/// drops the connection between two writes, which a crawl can't time.
#[test]
fn the_store_reconnects_after_its_connection_is_dropped() {
    let Some(test_store) = TestStore::take("the_store_reconnects_after_its_connection_is_dropped")
    else {
        return;
    };
    let (_, before) = test_store.client_ids();
    let mut store = test_store.connect();
    test_store.add_through(&mut store, "before").unwrap();

    // The store's connection is the one opened since `before`, other than
    // the one asking. No other test is connected: this one holds the turn.
    let (own, after) = test_store.client_ids();
    let opened: Vec<&String> = after.difference(&before).filter(|id| **id != own).collect();
    assert_eq!(opened.len(), 1, "the store should hold one connection");
    test_store.command(&["CLIENT", "KILL", "ID", opened[0]]);

    let _ = test_store.add_through(&mut store, "lost");
    test_store
        .add_through(&mut store, "after")
        .expect("the write after the lost one should reconnect");
    assert!(test_store.members("reconnected").contains("after"));
}

/// `--formats` that can't serve a requested kind stop the run at startup,
/// before anything is downloaded or written.
#[test]
fn formats_that_cannot_serve_a_kind_are_rejected() {
    let dir = workspace(
        "formats_that_cannot_serve_a_kind_are_rejected",
        &[(WARC_NAME, warc_archive())],
    );

    let output = cc_extract(&dir)
        .args([
            "--formats",
            "wet",
            "-e",
            "favicon",
            "--kvrocks",
            &no_store(&dir),
        ])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "cc-extract should fail:\n{stderr}"
    );
    assert!(
        stderr.contains("cannot extract favicon from wet"),
        "the message should name the kind and the Formats:\n{stderr}"
    );
}

/// A gzipped paths file cut short (an interrupted download of it) stops the
/// run at startup, rather than being read as if its first lines were all of
/// it. The fixture Shard is the first line and its WARC Archive is in
/// `download/`, so a run that went on would process it, with `--limit 1`
/// (or stop, here, on the store it can't reach).
#[test]
fn a_paths_file_cut_short_stops_the_run() {
    let dir = workspace(
        "a_paths_file_cut_short_stops_the_run",
        &[(WARC_NAME, warc_archive())],
    );
    let lines: String = (0..2000)
        .map(|n| ARCHIVE_URI.replace("-00000.warc.gz", &format!("-{n:05}.warc.gz\n")))
        .collect();
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(lines.as_bytes()).unwrap();
    let mut gzipped = encoder.finish().unwrap();
    gzipped.truncate(gzipped.len() / 2);
    fs::write(dir.join("warc.paths.gz"), gzipped).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_cc-extract"))
        .current_dir(&dir)
        .args(["warc.paths.gz", "--limit", "1"])
        .args(["--kvrocks", &no_store(&dir)])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "cc-extract should fail:\n{stderr}"
    );
    // The startup line names the file too: match the error itself.
    assert!(
        stderr.contains("cannot read 'warc.paths.gz'"),
        "the message should name the paths file:\n{stderr}"
    );
}

/// Only WARC serves `inline-favicon`, and `onion` reads the same WARC
/// Archive, the one downloaded. The WAT and WET Archives are not in
/// `download/`: fetching them would fail the run.
///
/// The PNG on two pages is one Artifact, keyed by the SHA-256 of its bytes,
/// with two Sightings.
#[test]
fn inline_favicon_plans_warc_and_onion_rides_along() {
    let Some(store) = TestStore::take("inline_favicon_plans_warc_and_onion_rides_along") else {
        return;
    };
    let dir = workspace(
        "inline_favicon_plans_warc_and_onion_rides_along",
        &[(WARC_NAME, inline_favicon_warc_archive())],
    );

    let stderr = crawl(&store, &dir, &["-e", "onion,inline-favicon"]);

    assert!(
        stderr.contains(&format!(
            "{SHARD}: extracting onion,inline-favicon from warc\n"
        )),
        "the Plan should be WARC:\n{stderr}"
    );
    let (findings, processed) = store.state();
    assert_eq!(
        processed,
        [format!("{SHARD} inline-favicon"), format!("{SHARD} onion")]
    );
    // `others @ ..` binds the rest of the slice: the kinds not requested.
    let [onions, favicons, inline_favicons, others @ ..] = &findings[..] else {
        panic!("the store is read for every kind");
    };
    assert_eq!(
        *onions,
        Findings::Sightings(HashMap::from([(
            TEXT_ONION.to_string(),
            vec![Sighting {
                page_url: PAGE.to_string(),
                date: DATE.to_string(),
                shard: Shard::from_archive_name(SHARD),
            }]
        )]))
    );
    assert!(favicons.is_empty());
    assert!(others.iter().all(Findings::is_empty));
    let sighting = |page_url: &str, date: &str| Sighting {
        page_url: page_url.to_string(),
        date: date.to_string(),
        shard: Shard::from_archive_name(SHARD),
    };
    assert_eq!(
        *inline_favicons,
        normalized(Findings::InlineFavicons(HashMap::from([(
            PNG_SHA256.to_string(),
            InlineFavicon {
                mmh3: PNG_MMH3,
                sha1: PNG_SHA1.to_string(),
                md5: PNG_MD5.to_string(),
                media_type: "image/png".to_string(),
                bytes: Vec::new(),
                sightings: vec![sighting(PAGE, DATE), sighting(OTHER_PAGE, OTHER_DATE)],
            }
        )])))
    );

    // The keys themselves, so the layout consumers read is pinned too.
    let strings = |pairs: &[(&str, &str)]| -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(field, value)| (field.to_string(), value.to_string()))
            .collect()
    };
    assert_eq!(
        store.fields(&format!("image:{PNG_SHA256}")),
        strings(&[
            ("media_type", "image/png"),
            ("mmh3", &PNG_MMH3.to_string()),
            ("sha1", PNG_SHA1),
            ("md5", PNG_MD5),
        ])
    );
    for index in [
        format!("mmh3:{PNG_MMH3}"),
        format!("sha1:{PNG_SHA1}"),
        format!("md5:{PNG_MD5}"),
    ] {
        assert_eq!(
            store.members(&index),
            BTreeSet::from([PNG_SHA256.to_string()]),
            "{index}"
        );
    }
    assert_eq!(
        store.members(&format!("inline-favicon:{PNG_SHA256}")),
        BTreeSet::from([page_id(PAGE), page_id(OTHER_PAGE)])
    );
    let id = page_id(PAGE);
    assert_eq!(
        store.fields(&format!("page:{id}")),
        strings(&[("page_url", PAGE), ("date", DATE), ("shard", SHARD)])
    );
    assert_eq!(
        store.members(&format!("page:{id}:inline-favicon")),
        BTreeSet::from([PNG_SHA256.to_string()])
    );
    assert_eq!(
        store.members(&format!("page:{id}:onion")),
        BTreeSet::from([TEXT_ONION.to_string()])
    );
    assert_eq!(
        store.members("artifacts:inline-favicon"),
        BTreeSet::from([PNG_SHA256.to_string()])
    );

    // Without `--save-images`, the image is written nowhere.
    assert_eq!(file_names(&dir), ["download", "warc.paths"]);
}

/// With `--save-images`, each image of the fixture is on disk under its
/// SHA-256, holding its exact bytes, with no temporary file beside it. A
/// second run finds the Shard done and writes nothing.
#[test]
fn save_images_writes_each_image_under_its_sha256() {
    let Some(store) = TestStore::take("save_images_writes_each_image_under_its_sha256") else {
        return;
    };
    let dir = workspace(
        "save_images_writes_each_image_under_its_sha256",
        &[(WARC_NAME, inline_favicon_warc_archive())],
    );
    let args = ["-e", "inline-favicon", "--save-images", "images"];

    crawl(&store, &dir, &args);

    let path = saved_png(&dir);
    assert_eq!(fs::read(&path).unwrap(), PNG);
    assert_eq!(file_names(path.parent().unwrap()), [PNG_SHA256]);
    assert_eq!(file_names(&dir.join("images")), [&PNG_SHA256[..2]]);
    assert_eq!(
        store.members("processed"),
        BTreeSet::from([format!("{SHARD} inline-favicon")])
    );

    let written = fs::metadata(&path).unwrap().modified().unwrap();
    let second_run = crawl(&store, &dir, &args);
    assert!(
        second_run.contains("already processed, skipping"),
        "the second run should skip the Shard:\n{second_run}"
    );
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), written);
}

/// A file already at an image's path is left as it is: one there is taken
/// for the image, saved whole by an earlier run.
#[test]
fn save_images_leaves_an_existing_file_as_it_is() {
    let Some(store) = TestStore::take("save_images_leaves_an_existing_file_as_it_is") else {
        return;
    };
    let dir = workspace(
        "save_images_leaves_an_existing_file_as_it_is",
        &[(WARC_NAME, inline_favicon_warc_archive())],
    );
    let path = saved_png(&dir);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "written before").unwrap();

    crawl(
        &store,
        &dir,
        &["-e", "inline-favicon", "--save-images", "images"],
    );

    assert_eq!(fs::read_to_string(&path).unwrap(), "written before");
    assert_eq!(
        store.members("processed"),
        BTreeSet::from([format!("{SHARD} inline-favicon")])
    );
}

/// An image that can't be saved leaves `inline-favicon` undone for the
/// Shard, with a message naming its path, and the run exits with
/// `EXIT_UNDONE`; `onion`, reading the same Archive, is done. Here a
/// regular file stands where the image's subdirectory should be.
#[test]
fn an_image_that_cannot_be_saved_exits_undone() {
    let Some(store) = TestStore::take("an_image_that_cannot_be_saved_exits_undone") else {
        return;
    };
    let dir = workspace(
        "an_image_that_cannot_be_saved_exits_undone",
        &[(WARC_NAME, inline_favicon_warc_archive())],
    );
    let path = saved_png(&dir);
    fs::create_dir_all(dir.join("images")).unwrap();
    fs::write(path.parent().unwrap(), "not a directory").unwrap();

    let output = cc_extract_into(&store, &dir)
        .args(["-e", "onion,inline-favicon", "--save-images", "images"])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(EXIT_UNDONE),
        "cc-extract should exit undone:\n{stderr}"
    );
    // The binary names the path as it was given, relative to its directory.
    let relative = path.strip_prefix(&dir).unwrap();
    assert!(
        stderr.contains(&relative.display().to_string()),
        "the message should name {}:\n{stderr}",
        relative.display()
    );
    assert_eq!(
        store.members("processed"),
        BTreeSet::from([format!("{SHARD} onion")])
    );
    // Nothing counts toward giving the Archive up: it parsed.
    assert!(store.members("failures").is_empty());
}

/// `--save-images` without `inline-favicon` is accepted, and the run says
/// at start-up that no image will be saved: only that kind finds images.
#[test]
fn save_images_without_inline_favicon_says_none_will_be_saved() {
    let dir = workspace(
        "save_images_without_inline_favicon_says_none_will_be_saved",
        &[],
    );

    // It stops at the store it can't reach, after the start-up lines.
    let output = cc_extract(&dir)
        .args(["-e", "onion", "--save-images", "images"])
        .args(["--kvrocks", &no_store(&dir)])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("inline-favicon is not requested: no image will be saved"),
        "the run should say no image will be saved:\n{stderr}"
    );
    assert!(!dir.join("images").exists());
}

/// The command a Slice's process runs: `--offset 0 --limit 2` over a paths
/// file of 4 Shards, `favicon` from WARC. `--formats warc` leaves `favicon`
/// no other combination, so a WARC Archive given up gives it up too,
/// instead of sending it to WAT.
const SLICE_ARGS: [&str; 8] = ["-o", "0", "-l", "2", "-e", "favicon", "--formats", "warc"];

/// A working directory for `test_name` with 4 Shards: their WARC Archives
/// in `download/`, the second one's not gzip. Returns it with the second
/// Archive's file name.
fn four_shards_second_corrupt(test_name: &str) -> (PathBuf, String) {
    let shards: Vec<(String, String, String)> = (0..4).map(nth_shard).collect();
    let archives: Vec<(&str, Vec<u8>)> = shards
        .iter()
        .enumerate()
        .map(|(n, (_, warc_name, _))| {
            let bytes = if n == 1 {
                b"not gzip".to_vec()
            } else {
                warc_archive()
            };
            (warc_name.as_str(), bytes)
        })
        .collect();
    let paths: Vec<String> = shards.iter().map(|(_, _, uri)| uri.clone()).collect();
    let dir = workspace_listing(test_name, &archives, &paths);
    (dir, shards[1].1.clone())
}

/// Processes on disjoint Slices of one paths file, run at the same time and
/// writing to one store, leave both Slices done in it: a SLURM array over
/// several nodes does the same, each node one more client of the store.
#[test]
fn processes_on_disjoint_slices_fill_one_store_together() {
    let test_name = "processes_on_disjoint_slices_fill_one_store_together";
    let Some(store) = TestStore::take(test_name) else {
        return;
    };
    let shards: Vec<(String, String, String)> = (0..4).map(nth_shard).collect();
    let archives: Vec<(&str, Vec<u8>)> = shards
        .iter()
        .map(|(_, warc_name, _)| (warc_name.as_str(), warc_archive()))
        .collect();
    let paths: Vec<String> = shards.iter().map(|(_, _, uri)| uri.clone()).collect();
    let dir = workspace_listing(test_name, &archives, &paths);

    // Both started before either is waited for.
    let processes: Vec<_> = ["0", "2"]
        .into_iter()
        .map(|offset| {
            cc_extract_into(&store, &dir)
                .args(["-o", offset, "-l", "2"])
                .args(["-e", "favicon"])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    for process in processes {
        let output = process.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "cc-extract failed:\n{stderr}");
    }

    let done: BTreeSet<String> = shards
        .iter()
        .map(|(shard, _, _)| format!("{shard} favicon"))
        .collect();
    assert_eq!(store.members("processed"), done);
    let sightings = shards
        .iter()
        .map(|(shard, _, _)| Sighting {
            page_url: PAGE.to_string(),
            date: DATE.to_string(),
            shard: Shard::from_archive_name(shard),
        })
        .collect();
    assert_eq!(
        store.read(async |kvrocks| findings_in(kvrocks, ArtifactKind::Favicon).await),
        normalized(Findings::Sightings(HashMap::from([(
            "https://example.com/icon.png".to_string(),
            sightings,
        )])))
    );
}

/// Running the same command again after exit 3 retries the undone pairs of
/// its Slice, never going on past it, and an Archive failing the same way
/// on every run is given up on the third: that run exits 4, and the next
/// one schedules nothing, exits 4 again and names the Archive and its last
/// error.
#[test]
fn reruns_stay_in_their_slice_and_give_up_an_archive_failing_on_three() {
    let test_name = "reruns_stay_in_their_slice_and_give_up_an_archive_failing_on_three";
    let Some(store) = TestStore::take(test_name) else {
        return;
    };
    let (dir, corrupt) = four_shards_second_corrupt(test_name);
    let (first_shard, _, _) = nth_shard(0);

    for (run_number, expected) in [(1, EXIT_UNDONE), (2, EXIT_UNDONE), (3, EXIT_GIVEN_UP)] {
        let (code, stderr) = run(&store, &dir, &SLICE_ARGS);

        assert_eq!(code, Some(expected), "run {run_number}:\n{stderr}");
        assert_eq!(
            store.members("processed"),
            BTreeSet::from([format!("{first_shard} favicon")]),
            "run {run_number}"
        );
        for n in [2, 3] {
            let (shard, _, _) = nth_shard(n);
            assert!(
                !stderr.contains(&shard),
                "run {run_number} went past its Slice:\n{stderr}"
            );
        }
        if run_number == 3 {
            assert!(
                stderr.contains(&format!("{corrupt}: given up")),
                "run 3 should give the Archive up:\n{stderr}"
            );
        }
    }

    let (code, stderr) = run(&store, &dir, &SLICE_ARGS);

    assert_eq!(code, Some(EXIT_GIVEN_UP), "run 4:\n{stderr}");
    assert!(
        stderr.contains("No Shards to process."),
        "run 4 should schedule nothing:\n{stderr}"
    );
    assert!(
        stderr.contains("Given-up Archives in the Slice: 1\n"),
        "run 4 should count the given-up Archive at start-up:\n{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "  {corrupt}: favicon undone, last error: Parse error: "
        )),
        "run 4 should name the Archive and its last error:\n{stderr}"
    );
    assert!(
        stderr.contains("1 skipped, 0 failed, 1 given up"),
        "the summary should count the given-up Shard:\n{stderr}"
    );
}

/// Deleting a given-up Archive's record, with the command the docs give,
/// schedules it again, its count started over: the next failure is its
/// first, and the run exits 3.
#[test]
fn deleting_its_record_retries_a_given_up_archive() {
    let test_name = "deleting_its_record_retries_a_given_up_archive";
    let Some(store) = TestStore::take(test_name) else {
        return;
    };
    let (dir, corrupt) = four_shards_second_corrupt(test_name);
    for _ in 0..3 {
        run(&store, &dir, &SLICE_ARGS);
    }

    store.command(&["DEL", &format!("failures:{corrupt}")]);
    let (code, stderr) = run(&store, &dir, &SLICE_ARGS);

    assert_eq!(code, Some(EXIT_UNDONE), "{stderr}");
    assert!(
        stderr.contains(&format!("{corrupt}: failure counted on 1 of 3 runs")),
        "the count should start over:\n{stderr}"
    );
}

/// Given up, the WARC Archive sends each kind to its next combination:
/// the run giving it up leaves `onion` and `favicon` to the next run, which
/// reads them from WAT + WET and WAT, and exits 4 for `inline-favicon`
/// alone, which no other Format serves.
#[test]
fn a_given_up_warc_leaves_only_inline_favicon_undone() {
    let test_name = "a_given_up_warc_leaves_only_inline_favicon_undone";
    let Some(store) = TestStore::take(test_name) else {
        return;
    };
    let dir = workspace(
        test_name,
        &[
            (WARC_NAME, b"not gzip".to_vec()),
            (WAT_NAME, wat_archive()),
            (WET_NAME, wet_archive()),
        ],
    );
    let args = ["-e", "onion,favicon,inline-favicon"];

    for run_number in 1..=3 {
        let (code, stderr) = run(&store, &dir, &args);
        assert_eq!(code, Some(EXIT_UNDONE), "run {run_number}:\n{stderr}");
        if run_number == 3 {
            assert!(
                stderr.contains(&format!("{WARC_NAME}: given up"))
                    && stderr.contains(&format!("{SHARD}] inline-favicon given up\n"))
                    && stderr.contains("onion,favicon will be extracted again next run"),
                "run 3 should give up inline-favicon only:\n{stderr}"
            );
        }
    }
    let (code, stderr) = run(&store, &dir, &args);

    assert_eq!(code, Some(EXIT_GIVEN_UP), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "{SHARD} — inline-favicon given up ({WARC_NAME})\n"
        )) && stderr.contains(&format!("{SHARD}: extracting onion,favicon from wat,wet\n")),
        "run 4 should read WAT + WET without inline-favicon:\n{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "  {WARC_NAME}: inline-favicon undone, last error: Parse error: "
        )),
        "the summary should name the Archive:\n{stderr}"
    );
    assert_eq!(
        store.state(),
        (
            expected_sightings(),
            vec![format!("{SHARD} favicon"), format!("{SHARD} onion")]
        )
    );
}

/// With the WARC Archive given up, then the WET, `onion` has no combination
/// left, and is given up under both; `favicon` is done from WAT.
#[test]
fn a_given_up_warc_and_wet_leave_onion_undone() {
    let test_name = "a_given_up_warc_and_wet_leave_onion_undone";
    let Some(store) = TestStore::take(test_name) else {
        return;
    };
    let dir = workspace(
        test_name,
        &[
            (WARC_NAME, b"not gzip".to_vec()),
            (WAT_NAME, wat_archive()),
            (WET_NAME, b"not gzip".to_vec()),
        ],
    );

    // Three runs give the WARC up, three more the WET, which `onion` reads
    // from the fourth on.
    for run_number in 1..=6 {
        let (code, stderr) = run(&store, &dir, &[]);
        let expected = if run_number == 6 {
            EXIT_GIVEN_UP
        } else {
            EXIT_UNDONE
        };
        assert_eq!(code, Some(expected), "run {run_number}:\n{stderr}");
    }
    let (code, stderr) = run(&store, &dir, &[]);

    assert_eq!(code, Some(EXIT_GIVEN_UP), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "{SHARD} — onion given up ({WARC_NAME}, {WET_NAME}), skipping"
        )),
        "the Shard should not be scheduled:\n{stderr}"
    );
    for archive in [WARC_NAME, WET_NAME] {
        assert!(
            stderr.contains(&format!("  {archive}: onion undone, last error: ")),
            "the summary should name {archive}:\n{stderr}"
        );
    }
    assert_eq!(
        store.members("processed"),
        BTreeSet::from([format!("{SHARD} favicon")])
    );
}

/// `--max-memory` caps only in-memory downloads: without `--transport
/// memory` it is accepted, and the run says at start-up that it has no
/// effect.
#[test]
fn max_memory_without_the_memory_transport_says_it_has_no_effect() {
    let dir = workspace(
        "max_memory_without_the_memory_transport_says_it_has_no_effect",
        &[],
    );

    // It stops at the store it can't reach, after the start-up lines.
    let output = cc_extract(&dir)
        .args(["--max-memory", "2.5", "--kvrocks", &no_store(&dir)])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("--max-memory only caps --transport memory: it has no effect here"),
        "the run should say --max-memory has no effect:\n{stderr}"
    );
}
