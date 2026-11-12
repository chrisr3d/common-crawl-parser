// Tests for downloading an Archive and saving it to `download/`.
//
// The crawl takes a file at an Archive's name in `download/` as that
// Archive, complete: it parses it instead of downloading it again. So the
// bytes may reach that name only once all of them arrived. The first tests
// hand `save_archive` the body as a stream of chunks, the way the HTTP
// client delivers it, so no network is needed.
//
// A download must also end: one whose server stops sending data fails after
// the client's read timeout, while a slow one that keeps receiving data is
// never cut. A failed download says whether its failure would happen again
// (a 404), and so counts toward giving the Archive up. Those tests download
// from a server of their own on 127.0.0.1. So does the one checking that a
// download in flight goes on while the crawl writes a finished Shard
// (`spawn_each`).
//
// Under a Bandwidth cap, a download arrives whole, no faster than the cap,
// and is never paced into its read timeout. Every download counts its
// bytes, and the failures that may say too many downloads run at once:
// what the Ramp measures.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use cc_extract::bandwidth::CATCH_UP;
use cc_extract::{
    HttpClient, Jobs, download_failure_repeats, download_to, download_to_memory, save_archive,
    spawn_each,
};
use futures::stream::{self, StreamExt};
use tokio::time::timeout;

const ARCHIVE_NAME: &str = "CC-MAIN-20250101000000-20250101010101-00000.warc.wat.gz";

/// The read timeout of the tests' HTTP client: short, so that a stalled
/// download fails quickly.
const READ_TIMEOUT: Duration = Duration::from_millis(500);

/// How much longer than expected a download may take before its test
/// counts it as hung, rather than waiting for it forever.
const MARGIN: Duration = Duration::from_secs(2);

/// A slow download's body comes in `SLOW_CHUNKS` chunks, one every
/// `SLOW_GAP`: each wait is shorter than `READ_TIMEOUT`, all of them
/// together longer.
const SLOW_CHUNKS: u32 = 8;
const SLOW_GAP: Duration = Duration::from_millis(100);

/// A capped download's body: 100,000 bytes, under a cap of 200,000 bytes
/// per second, take half a second.
const CAPPED_BODY: usize = 100_000;
const CAP: f64 = 200_000.0;

/// The read timeout of the client of a capped download: long enough for
/// the cap to hold it back, each wait lasting at most a tenth of it.
const CAPPED_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// An empty `download/` directory of its own for `test_name`, inside
/// Cargo's scratch directory for integration tests.
fn download_dir(test_name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(test_name)
        .join("download");
    // Start clean: a previous aborted run may have left files behind.
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// The names of the files in `dir`.
fn file_names(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// Start a server on a free port of 127.0.0.1, on a thread of its own, that
/// reads one HTTP request and answers it with `respond`. Returns the URL of
/// the Archive to request from it.
///
/// `respond` is any closure run once (`FnOnce`), so it can hold what it
/// answers with; `Send + 'static`, as the thread it moves to may outlive
/// this call.
fn serve_once(respond: impl FnOnce(TcpStream) + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/{}", listener.local_addr().unwrap(), ARCHIVE_NAME);
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        // A GET request has no body: it ends with an empty line, `\r\n`.
        let mut request = BufReader::new(&stream);
        let mut line = String::new();
        while request.read_line(&mut line).unwrap_or(0) > 2 {
            line.clear();
        }
        respond(stream);
    });
    url
}

/// Announce 1,000 bytes and send 500.
fn send_half(stream: &mut TcpStream) {
    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
    let _ = stream.write_all(&[b'x'; 500]);
}

/// Announce 1,000 bytes, send 500, then send nothing more, keeping the
/// connection open until the client closes it.
fn stall(mut stream: TcpStream) {
    send_half(&mut stream);
    // Blocks until the client closes the connection (the read returns 0).
    let _ = stream.read(&mut [0; 1]);
}

/// Announce 1,000 bytes, send 500, then close the connection: `stream` is
/// dropped on return.
fn cut_off(mut stream: TcpStream) {
    send_half(&mut stream);
}

/// Answer with `status`, such as `404 Not Found`, and an empty body.
fn answer(status: &'static str) -> impl FnOnce(TcpStream) + Send + 'static {
    move |mut stream| {
        let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
    }
}

/// Announce `body`'s length, and send it whole at once: only the client
/// sets the pace.
fn send(body: Vec<u8>) -> impl FnOnce(TcpStream) + Send + 'static {
    move |mut stream| {
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(&body);
    }
}

/// The body of a capped download: bytes that are not all alike, so one
/// out of place shows.
fn capped_body() -> Vec<u8> {
    (0..CAPPED_BODY).map(|index| (index % 251) as u8).collect()
}

/// How long `CAPPED_BODY` bytes take at `CAP`, but for the time a cap
/// unused before the download makes up for.
fn capped_duration() -> Duration {
    Duration::from_secs_f64(CAPPED_BODY as f64 / CAP) - CATCH_UP
}

/// The chunks of a slow download's body.
fn slow_chunks() -> Vec<Vec<u8>> {
    (0..SLOW_CHUNKS)
        .map(|index| format!("chunk {index}\n").into_bytes())
        .collect()
}

/// Announce the length of `slow_chunks`, then send them one at a time,
/// each `SLOW_GAP` after the one before.
fn trickle(mut stream: TcpStream) {
    let chunks = slow_chunks();
    let length: usize = chunks.iter().map(Vec::len).sum();
    // Send each chunk at once, rather than holding a small one back until
    // the previous is acknowledged (Nagle's algorithm).
    let _ = stream.set_nodelay(true);
    let _ = write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n"
    );
    for chunk in chunks {
        thread::sleep(SLOW_GAP);
        let _ = stream.write_all(&chunk);
    }
}

#[tokio::test]
async fn archive_appears_at_its_name_only_once_complete() {
    let dir = download_dir("archive_appears_at_its_name_only_once_complete");
    let local_path = dir.join(ARCHIVE_NAME);
    let chunks = [b"first ".to_vec(), b"second ".to_vec(), b"last".to_vec()];
    // The stream is asked for each chunk once the ones before it are
    // written: the Archive's name must still be free then.
    let body = stream::iter(chunks.clone()).map(|chunk| {
        assert!(!local_path.exists(), "the Archive appeared before its end");
        Ok::<_, io::Error>(chunk)
    });

    let length = chunks.concat().len() as u64;
    save_archive(body, Some(length), &local_path).await.unwrap();

    assert_eq!(fs::read(&local_path).unwrap(), b"first second last");
    assert_eq!(file_names(&dir), [ARCHIVE_NAME]);
}

/// Fewer bytes than the `Content-Length` the server announced: the
/// connection was cut, and the Archive is cut short.
#[tokio::test]
async fn download_short_of_its_content_length_leaves_nothing() {
    let dir = download_dir("download_short_of_its_content_length_leaves_nothing");
    let body = stream::iter([Ok::<_, io::Error>(b"cut short".to_vec())]);

    let saved = save_archive(body, Some(1_000), &dir.join(ARCHIVE_NAME)).await;

    assert!(saved.is_err());
    assert!(file_names(&dir).is_empty(), "{:?}", file_names(&dir));
}

#[tokio::test]
async fn download_failing_part_way_leaves_nothing() {
    let dir = download_dir("download_failing_part_way_leaves_nothing");
    let body = stream::iter([
        Ok(b"first ".to_vec()),
        Err(io::Error::other("connection reset")),
    ]);

    let saved = save_archive(body, None, &dir.join(ARCHIVE_NAME)).await;

    assert!(saved.is_err());
    assert!(file_names(&dir).is_empty(), "{:?}", file_names(&dir));
}

#[tokio::test]
async fn stalled_download_fails_and_leaves_nothing() {
    let dir = download_dir("stalled_download_fails_and_leaves_nothing");
    let url = serve_once(stall);
    let client = HttpClient::new(READ_TIMEOUT).unwrap();

    let local_path = dir.join(ARCHIVE_NAME);
    let download = download_to(&client, &url, &local_path);
    let saved = timeout(READ_TIMEOUT + MARGIN, download)
        .await
        .expect("the stalled download hung");

    assert_eq!(saved.unwrap_err().to_string(), "no data received for 0.5 s");
    assert!(file_names(&dir).is_empty(), "{:?}", file_names(&dir));
}

#[tokio::test]
async fn stalled_download_to_memory_fails() {
    let url = serve_once(stall);
    let client = HttpClient::new(READ_TIMEOUT).unwrap();

    let downloaded = timeout(READ_TIMEOUT + MARGIN, download_to_memory(&client, &url))
        .await
        .expect("the stalled download hung");

    assert_eq!(
        downloaded.unwrap_err().to_string(),
        "no data received for 0.5 s"
    );
}

/// The connection closed before the body announced: the Archive in memory
/// would be cut short, so the download fails rather than hand it to the
/// parser. A later run may receive it whole: the failure doesn't count.
#[tokio::test]
async fn download_to_memory_cut_off_fails() {
    let url = serve_once(cut_off);
    let client = HttpClient::new(READ_TIMEOUT).unwrap();

    let downloaded = timeout(READ_TIMEOUT + MARGIN, download_to_memory(&client, &url))
        .await
        .expect("the cut-off download hung");

    let error = downloaded.unwrap_err();
    assert!(!download_failure_repeats(&*error), "{error}");
}

#[tokio::test]
async fn slow_download_still_receiving_data_completes() {
    let dir = download_dir("slow_download_still_receiving_data_completes");
    let url = serve_once(trickle);
    let client = HttpClient::new(READ_TIMEOUT).unwrap();

    let started = Instant::now();
    let local_path = dir.join(ARCHIVE_NAME);
    let download = download_to(&client, &url, &local_path);
    timeout(SLOW_GAP * SLOW_CHUNKS + MARGIN, download)
        .await
        .expect("the slow download hung")
        .unwrap();

    // Longer than the read timeout in all, yet not cut.
    assert!(started.elapsed() > READ_TIMEOUT);
    assert_eq!(fs::read(&local_path).unwrap(), slow_chunks().concat());
    assert_eq!(file_names(&dir), [ARCHIVE_NAME]);
}

#[tokio::test]
async fn slow_download_to_memory_still_receiving_data_completes() {
    let url = serve_once(trickle);
    let client = HttpClient::new(READ_TIMEOUT).unwrap();

    let started = Instant::now();
    let downloaded = timeout(
        SLOW_GAP * SLOW_CHUNKS + MARGIN,
        download_to_memory(&client, &url),
    )
    .await
    .expect("the slow download hung")
    .unwrap();

    // Longer than the read timeout in all, yet not cut.
    assert!(started.elapsed() > READ_TIMEOUT);
    assert_eq!(downloaded, slow_chunks().concat());
}

/// The crawl takes each finished Shard in turn and writes it to the store,
/// while the other Shards download. A write lasting longer than the read
/// timeout (a store slowed by many writers) must not fail the downloads in
/// flight meanwhile: they go on in tasks of their own.
#[tokio::test]
async fn a_download_in_flight_goes_on_while_the_finished_are_taken_slowly() {
    let url = serve_once(trickle);
    let client = HttpClient::new(READ_TIMEOUT).unwrap();
    // `None` finishes at once, `Some(url)` downloads from the slow server.
    let job = |url: Option<String>| {
        let client = client.clone();
        async move {
            match url {
                Some(url) => Some(download_to_memory(&client, &url).await),
                None => None,
            }
        }
    };
    let mut finished = spawn_each([Some(url), None].map(job), Jobs::new(2, 2));

    let first = timeout(MARGIN, finished.next()).await.unwrap().unwrap();
    assert!(
        first.is_none(),
        "the job with nothing to download comes first"
    );
    // As long as the whole download, longer than the read timeout.
    tokio::time::sleep(SLOW_GAP * SLOW_CHUNKS).await;
    let downloaded = timeout(MARGIN, finished.next())
        .await
        .expect("the download hung")
        .unwrap()
        .unwrap()
        .unwrap();

    assert_eq!(downloaded, slow_chunks().concat());
}

/// A download answered 404 fails the same way every time: its failure
/// counts toward giving the Archive up, on disk as in memory. 408, 429 and
/// 503 say to come back later, and a stalled download may come through on
/// the next run: those don't count.
#[tokio::test]
async fn only_download_failures_that_repeat_count() {
    let dir = download_dir("only_download_failures_that_repeat_count");
    let client = HttpClient::new(READ_TIMEOUT).unwrap();
    let statuses = [
        ("404 Not Found", true),
        ("408 Request Timeout", false),
        ("429 Too Many Requests", false),
        ("503 Service Unavailable", false),
    ];

    for (status, counted) in statuses {
        let url = serve_once(answer(status));
        let to_disk = download_to(&client, &url, &dir.join(ARCHIVE_NAME)).await;
        assert_eq!(
            download_failure_repeats(&*to_disk.unwrap_err()),
            counted,
            "{status}, on disk"
        );

        let url = serve_once(answer(status));
        let to_memory = download_to_memory(&client, &url).await;
        assert_eq!(
            download_failure_repeats(&*to_memory.unwrap_err()),
            counted,
            "{status}, in memory"
        );
    }

    let url = serve_once(stall);
    let stalled = timeout(READ_TIMEOUT + MARGIN, download_to_memory(&client, &url))
        .await
        .expect("the stalled download hung");
    assert!(!download_failure_repeats(&*stalled.unwrap_err()));
}

#[tokio::test]
async fn a_capped_download_arrives_whole_no_faster_than_the_cap() {
    let dir = download_dir("a_capped_download_arrives_whole_no_faster_than_the_cap");
    let url = serve_once(send(capped_body()));
    let client = HttpClient::new(CAPPED_READ_TIMEOUT).unwrap();
    client.cap_bandwidth(CAP);

    let started = Instant::now();
    let local_path = dir.join(ARCHIVE_NAME);
    let download = download_to(&client, &url, &local_path);
    timeout(capped_duration() + MARGIN, download)
        .await
        .expect("the capped download hung")
        .unwrap();

    assert!(
        started.elapsed() >= capped_duration(),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(fs::read(&local_path).unwrap(), capped_body());
}

#[tokio::test]
async fn a_capped_download_to_memory_arrives_whole_no_faster_than_the_cap() {
    let url = serve_once(send(capped_body()));
    let client = HttpClient::new(CAPPED_READ_TIMEOUT).unwrap();
    client.cap_bandwidth(CAP);

    let started = Instant::now();
    let downloaded = timeout(
        capped_duration() + MARGIN,
        download_to_memory(&client, &url),
    )
    .await
    .expect("the capped download hung")
    .unwrap();

    assert!(
        started.elapsed() >= capped_duration(),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(downloaded, capped_body());
}

/// 1,000 bytes per second would hold the 100,000 bytes for 100 s, far past
/// the 0.5 s read timeout: the download goes faster than the cap instead
/// of failing.
#[tokio::test]
async fn a_cap_too_low_to_hold_within_the_read_timeout_is_exceeded() {
    let url = serve_once(send(capped_body()));
    let client = HttpClient::new(READ_TIMEOUT).unwrap();
    client.cap_bandwidth(1_000.0);

    let downloaded = timeout(MARGIN, download_to_memory(&client, &url))
        .await
        .expect("the capped download hung")
        .unwrap();

    assert_eq!(downloaded, capped_body());
}

/// The Ramp reads, from the client every download goes through, the bytes
/// received and the failures that may say too many downloads run at once:
/// 503, a body cut short, a stall. Not a 404, which says nothing of how
/// many run.
#[tokio::test]
async fn downloads_count_their_bytes_and_their_failures_that_may_say_too_many() {
    let dir = download_dir("downloads_count_their_bytes_and_their_failures_that_may_say_too_many");
    let client = HttpClient::new(READ_TIMEOUT).unwrap();

    let url = serve_once(send(capped_body()));
    download_to(&client, &url, &dir.join(ARCHIVE_NAME))
        .await
        .unwrap();
    let url = serve_once(send(capped_body()));
    download_to_memory(&client, &url).await.unwrap();
    assert_eq!(client.bytes_received(), 2 * CAPPED_BODY as u64);
    assert_eq!(client.overload_failures(), 0);

    let url = serve_once(answer("404 Not Found"));
    download_to_memory(&client, &url).await.unwrap_err();
    assert_eq!(client.overload_failures(), 0, "404");

    let url = serve_once(answer("503 Service Unavailable"));
    download_to_memory(&client, &url).await.unwrap_err();
    assert_eq!(client.overload_failures(), 1, "503");

    let url = serve_once(cut_off);
    download_to(&client, &url, &dir.join("cut-off.warc.gz"))
        .await
        .unwrap_err();
    assert_eq!(client.overload_failures(), 2, "cut off");

    let url = serve_once(stall);
    timeout(READ_TIMEOUT + MARGIN, download_to_memory(&client, &url))
        .await
        .expect("the stalled download hung")
        .unwrap_err();
    assert_eq!(client.overload_failures(), 3, "stalled");
}
