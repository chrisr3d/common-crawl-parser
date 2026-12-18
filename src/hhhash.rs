// HHHash — a server's fingerprint from the names of its response headers
//
// Servers of one make, set up alike, send the same headers in the same
// order. HHHash (HTTP Headers Hashing) hashes those names, in order, into
// one value, `hhh:<version>:<sha256>`, equal for two servers answering
// alike. The hash is computed as in AIL and Lookyloo, so it compares with
// theirs; the version is written as in Lookyloo, where AIL always writes `1`.
//
// The crawler edits the headers it writes in an Archive, as they describe
// the body sent, compressed or in chunks, where the Archive holds it
// decoded. `server_names` undoes that: the names hashed are the server's.

use crate::inline_favicon::sha256_hex;
use crate::page_record::ResponseHeader;

/// The version of HTTP a server answered in, the `<version>` of an HHHash.
///
/// It is part of the value because HTTP/2 has every name in lower case: one
/// server gives two hashes, one per version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HttpVersion {
    /// HTTP/1.0 and HTTP/1.1.
    Http1,
    /// HTTP/2.
    Http2,
}

impl HttpVersion {
    /// The version among `protocols`, a record's `WARC-Protocol` values,
    /// else the one of the status line, such as `HTTP/1.1`.
    ///
    /// The status line comes second because the crawler writes `HTTP/1.1` in
    /// it for an HTTP/2 answer, which has no status line of its own. It is
    /// all there is in CC-NEWS, and in CC-MAIN before mid-2024.
    ///
    /// `filter_map` drops the protocols naming no version (`tls/1.3`), and
    /// `max` takes the highest of the others, wherever it is listed: the
    /// derived `Ord` ranks the variants as declared. `or_else` runs its
    /// closure only when there was none.
    pub fn of(protocols: &[&[u8]], status_version: Option<&[u8]>) -> Option<Self> {
        protocols
            .iter()
            .filter_map(|protocol| Self::parse(protocol))
            .max()
            .or_else(|| status_version.and_then(Self::parse))
    }

    /// The version `name` stands for: `h2`, `http/1.1`, `HTTP/1.0`, ...
    fn parse(name: &[u8]) -> Option<Self> {
        match name.to_ascii_lowercase().as_slice() {
            b"h2" | b"http/2" | b"http/2.0" => Some(HttpVersion::Http2),
            b"http/1.0" | b"http/1.1" => Some(HttpVersion::Http1),
            _ => None,
        }
    }

    /// The number written in the hash.
    fn number(self) -> u8 {
        match self {
            HttpVersion::Http1 => 1,
            HttpVersion::Http2 => 2,
        }
    }
}

/// What the crawler puts before the name of a header it hides, in place:
/// `X-Crawler-content-encoding: gzip`.
const HIDDEN: &[u8] = b"X-Crawler-";

/// The name of the header the crawler adds, always spelled so: the length of
/// the body as the Archive holds it.
const ADDED: &[u8] = b"Content-Length";

/// The HHHash of a response answered in `version` with `headers`, in the
/// order received. `None` if the server sent none.
///
/// The names are joined by `:`, their case kept, a name equal to the one
/// before it skipped (several `Set-Cookie` in a row count once).
pub fn hhhash(headers: &[ResponseHeader<'_>], version: HttpVersion) -> Option<String> {
    let mut names = server_names(headers, version);
    // Removes each item equal to the one before it, and only those: the same
    // name further on stays.
    names.dedup();
    if names.is_empty() {
        return None;
    }
    let digest = sha256_hex(&names.join(&b':'));
    Some(format!("hhh:{}:{digest}", version.number()))
}

/// The header names the server sent, from the `headers` the crawler wrote.
///
/// The crawler hides `Content-Encoding`, `Transfer-Encoding` and a
/// `Content-Length` that isn't the decoded body's under `X-Crawler-`:
/// without that prefix, the name is the server's again. It also adds a
/// `Content-Length` of its own, removed here wherever it can't be the
/// server's:
///
/// - right after the one it hid;
/// - last, in an HTTP/2 answer, whose names are all in lower case;
/// - last, when it hid a `Transfer-Encoding`: a body sent in chunks has no
///   length announced.
///
/// A last `Content-Length` in any other answer stays: nothing tells whether
/// the server sent it or not.
fn server_names<'a>(headers: &[ResponseHeader<'a>], version: HttpVersion) -> Vec<&'a [u8]> {
    let hides = |header: &ResponseHeader<'_>, name: &[u8]| {
        header
            .name
            .strip_prefix(HIDDEN)
            .is_some_and(|hidden| hidden.eq_ignore_ascii_case(name))
    };
    let last_is_added = version == HttpVersion::Http2
        || headers
            .iter()
            .any(|header| hides(header, b"Transfer-Encoding"));

    let mut names = Vec::with_capacity(headers.len());
    for (i, header) in headers.iter().enumerate() {
        let after_the_hidden_one = i > 0 && hides(&headers[i - 1], ADDED);
        let is_last = i + 1 == headers.len();
        if header.name == ADDED && (after_the_hidden_one || (is_last && last_is_added)) {
            continue;
        }
        names.push(header.name.strip_prefix(HIDDEN).unwrap_or(header.name));
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use HttpVersion::{Http1, Http2};

    /// The HHHash of headers with these names.
    fn hash(names: &[&str], version: HttpVersion) -> Option<String> {
        let headers: Vec<ResponseHeader<'_>> = names
            .iter()
            .map(|name| ResponseHeader {
                name: name.as_bytes(),
                value: b"any",
            })
            .collect();
        hhhash(&headers, version)
    }

    /// Fail unless the headers `written` in an Archive hash as the text
    /// `hashed`, the server's names joined by `:`.
    fn assert_hashes(written: &[&str], version: HttpVersion, hashed: &str) {
        let number = if version == Http1 { 1 } else { 2 };
        assert_eq!(
            hash(written, version),
            Some(format!("hhh:{number}:{}", sha256_hex(hashed.as_bytes()))),
            "{written:?}"
        );
    }

    #[test]
    fn the_published_example_gives_its_value() {
        // The value is the one in HHHash's README; the names behind it are
        // listed in the README of its R library.
        let names = [
            "Date",
            "Server",
            "Strict-Transport-Security",
            "Last-Modified",
            "ETag",
            "Accept-Ranges",
            "Content-Length",
            "Content-Security-Policy",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "X-XSS-Protection",
            "Content-Type",
        ];
        assert_eq!(
            hash(&names, Http1).as_deref(),
            Some("hhh:1:78f7ef0651bac1a5ea42ed9d22242ed8725f07815091032a34ab4e30d3c3cefc")
        );
    }

    #[test]
    fn a_name_equal_to_the_previous_one_is_skipped() {
        assert_hashes(
            &["Server", "Set-Cookie", "Set-Cookie", "Date", "Set-Cookie"],
            Http1,
            "Server:Set-Cookie:Date:Set-Cookie",
        );
        assert_hashes(&["Vary", "vary"], Http1, "Vary:vary");
    }

    #[test]
    fn case_counts() {
        assert_ne!(hash(&["Server"], Http1), hash(&["server"], Http1));
    }

    #[test]
    fn hidden_headers_get_their_name_back() {
        assert_hashes(
            &["server", "X-Crawler-content-encoding", "vary"],
            Http2,
            "server:content-encoding:vary",
        );
        assert_hashes(
            &["X-Crawler-Transfer-Encoding", "Server"],
            Http1,
            "Transfer-Encoding:Server",
        );
    }

    #[test]
    fn the_length_added_after_the_hidden_one_is_removed() {
        assert_hashes(
            &["X-Crawler-content-length", "Content-Length", "date"],
            Http2,
            "content-length:date",
        );
        assert_hashes(
            &["X-Crawler-Content-Length", "Content-Length", "Date"],
            Http1,
            "Content-Length:Date",
        );
    }

    #[test]
    fn a_last_length_is_removed_only_when_it_cannot_be_the_servers() {
        assert_hashes(&["server", "Content-Length"], Http2, "server");
        assert_hashes(
            &["X-Crawler-transfer-encoding", "Date", "Content-Length"],
            Http1,
            "transfer-encoding:Date",
        );
        // Perhaps the server's.
        assert_hashes(&["Date", "Content-Length"], Http1, "Date:Content-Length");
        // The server's: in lower case in HTTP/2, or not last.
        assert_hashes(&["date", "content-length"], Http2, "date:content-length");
        assert_hashes(
            &["server", "Content-Length", "date"],
            Http2,
            "server:Content-Length:date",
        );
        assert_hashes(
            &["X-Crawler-Transfer-Encoding", "Content-Length", "Date"],
            Http1,
            "Transfer-Encoding:Content-Length:Date",
        );
    }

    #[test]
    fn no_header_of_the_server_gives_nothing() {
        assert_eq!(hash(&[], Http1), None);
        assert_eq!(hash(&["Content-Length"], Http2), None);
    }

    #[test]
    fn the_version_is_the_protocol_else_the_status_line() {
        let of = |protocols: &[&str], status: Option<&str>| {
            let protocols: Vec<&[u8]> = protocols.iter().map(|p| p.as_bytes()).collect();
            HttpVersion::of(&protocols, status.map(str::as_bytes))
        };
        // The crawler's status line says HTTP/1.1 whatever was spoken.
        assert_eq!(of(&["h2", "tls/1.3"], Some("HTTP/1.1")), Some(Http2));
        assert_eq!(of(&["http/1.1", "h2"], None), Some(Http2));
        assert_eq!(of(&["http/1.1"], Some("HTTP/1.1")), Some(Http1));
        assert_eq!(of(&["http/1.0", "tls/1.3"], None), Some(Http1));
        assert_eq!(of(&[], Some("HTTP/1.0")), Some(Http1));
        assert_eq!(of(&[], Some("HTTP/2")), Some(Http2));
        assert_eq!(of(&["tls/1.3"], Some("HTTP/1.1")), Some(Http1));
        assert_eq!(of(&[], Some("ICY")), None);
        assert_eq!(of(&[], None), None);
    }
}
