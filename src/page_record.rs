// Page records — one crawled page, as every extractor sees it
//
// The record parsers in `warc_parser` produce different types: the streaming
// parser owns its bytes (`WarcRecord`), the mmap parser borrows them from
// the mapped file (`WarcSlice`). `parse_archive` turns either into a
// `PageRecord` that *borrows* the same bytes, so extractors work on one
// type without anything being copied.
//
// One variant per Format. A WAT record is JSON: it is parsed here, once,
// into `WatMetadata`, and every extractor reads the parsed fields. A WARC
// record is an HTTP response: which ones are HTML pages, and the charset
// each is read in (`charset`), is decided here too.
//
// Both hold what is known of the server: the headers it answered with, the
// address it was reached at and the protocols spoken. One has them as lines,
// the other as JSON: `PageRecord::response_headers`, `ip_address`,
// `protocols` and `status_version` give the same for either.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::fmt;
use std::sync::LazyLock;

use memchr::memmem;
use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};

use crate::charset::Charset;

/// One crawled page read from an Archive.
///
/// ## Lifetimes: `PageRecord<'a>`
///
/// A `PageRecord` holds references (`&'a str`, `&'a [u8]`), not owned data.
/// The lifetime parameter `'a` names how long the borrowed bytes live, and
/// the compiler checks that no `PageRecord` outlives them. In the parsing
/// loop, `'a` is one iteration: the record borrows the current
/// `WarcRecord`'s buffers (or a region of the mmap) and is gone before the
/// next record is read.
///
/// ## Exhaustive `match`
///
/// Extractors `match` on the record's variant without a `_` catch-all arm.
/// When a variant is added, every such `match` stops compiling until it
/// says what to do with that Format's records, so no extractor can silently
/// ignore a new Format.
pub enum PageRecord<'a> {
    /// A WARC `response` record.
    Warc(WarcResponse<'a>),
    /// A WAT `metadata` record made from a WARC `response` record.
    Wat(WatMetadata<'a>),
    /// A WET `conversion` record.
    Wet(WetConversion<'a>),
}

impl<'a> PageRecord<'a> {
    /// URL of the crawled page.
    pub fn page_url(&self) -> &'a str {
        match self {
            PageRecord::Warc(response) => response.page_url,
            PageRecord::Wat(metadata) => metadata.page_url,
            PageRecord::Wet(conversion) => conversion.page_url,
        }
    }

    /// When the page was crawled.
    ///
    /// Borrowed from `self`, not for `'a` like `page_url`: a WAT date is a
    /// `Cow` that may own its string (see `WatMetadata`), and an owned
    /// string lives only as long as the record holding it.
    pub fn date(&self) -> &str {
        match self {
            PageRecord::Warc(response) => response.date,
            PageRecord::Wat(metadata) => &metadata.date,
            PageRecord::Wet(conversion) => conversion.date,
        }
    }

    /// The headers of the HTTP response, in order; none for a WET record,
    /// which keeps only the page's text.
    ///
    /// The list borrows from `self`, like `date`: a WAT header written with
    /// an escape is a string the record owns.
    pub fn response_headers(&self) -> Vec<ResponseHeader<'_>> {
        match self {
            PageRecord::Warc(response) => split_http_response(response.http_response)
                .map(|(http_headers, _)| header_lines(http_headers).collect())
                .unwrap_or_default(),
            PageRecord::Wat(metadata) => metadata
                .answer()
                .headers
                .iter()
                .map(|(name, value)| ResponseHeader {
                    name: name.as_bytes(),
                    value: value.as_bytes().trim_ascii(),
                })
                .collect(),
            PageRecord::Wet(_) => Vec::new(),
        }
    }

    /// The `WARC-IP-Address` of the response, as written: the address the
    /// crawler connected to. `None` if the response has none (CC-NEWS writes
    /// it on the `request` record only), and for a WET record.
    pub fn ip_address(&self) -> Option<&[u8]> {
        match self {
            PageRecord::Warc(response) => response.ip_address,
            PageRecord::Wat(metadata) => metadata.ip_address.as_deref().map(str::as_bytes),
            PageRecord::Wet(_) => None,
        }
    }

    /// The `WARC-Protocol` values of the response, in order: `h2` then
    /// `tls/1.3`. None in CC-NEWS, in CC-MAIN before mid-2024, and for a WET
    /// record.
    pub fn protocols(&self) -> Vec<&[u8]> {
        match self {
            PageRecord::Warc(response) => response.protocols.clone(),
            PageRecord::Wat(metadata) => metadata.protocols.iter().map(|p| p.as_bytes()).collect(),
            PageRecord::Wet(_) => Vec::new(),
        }
    }

    /// The version the status line starts with, such as `HTTP/1.1`. The
    /// crawler writes that one for an HTTP/2 answer too: `protocols` tells
    /// them apart. `None` if there is none, and for a WET record.
    pub fn status_version(&self) -> Option<&[u8]> {
        let version = match self {
            // `split` always gives a first item, if only an empty one.
            PageRecord::Warc(response) => response
                .http_response
                .split(u8::is_ascii_whitespace)
                .next()?,
            PageRecord::Wat(metadata) => metadata.answer().version.as_deref()?.as_bytes(),
            PageRecord::Wet(_) => return None,
        };
        (!version.is_empty()).then_some(version)
    }
}

/// One header of an HTTP response. A header sent twice is two of them.
///
/// Bytes, not text: HTTP doesn't say which charset a value is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseHeader<'a> {
    /// The name as the server wrote it, `Server` or `server`: names are to
    /// be compared ignoring case.
    pub name: &'a [u8],
    /// The value as written, less the whitespace around it.
    pub value: &'a [u8],
}

/// A WARC `response` record: page URL, crawl date, the type Common Crawl
/// identified, how the server was reached and the full HTTP response.
pub struct WarcResponse<'a> {
    /// The `WARC-Target-URI` header.
    pub page_url: &'a str,
    /// The `WARC-Date` header.
    pub date: &'a str,
    /// The `WARC-Identified-Payload-Type` header: the type Common Crawl
    /// detected from the HTTP body's bytes, such as `text/html`. `None`
    /// when the record has none (CC-NEWS writes none).
    pub identified_payload_type: Option<&'a [u8]>,
    /// The `WARC-IP-Address` header; `None` when the record has none.
    pub ip_address: Option<&'a [u8]>,
    /// The `WARC-Protocol` headers' values, in order.
    pub protocols: Vec<&'a [u8]>,
    /// The complete HTTP response: status line, headers, blank line, body.
    pub http_response: &'a [u8],
}

impl<'a> WarcResponse<'a> {
    /// The HTTP body and its charset, if the response is an HTML page.
    ///
    /// A response is HTML when either type says so:
    ///
    /// - the type Common Crawl identified from the bytes is `text/html` or
    ///   `application/xhtml+xml`. A server's `Content-Type` is often missing
    ///   or wrong (`text/plain`, `charset=utf-8` alone, a first
    ///   `application/octet-stream`), and this type still finds the page;
    /// - or the server's first `Content-Type` holds `text/html` or
    ///   `application/xhtml`. A browser renders such a page as HTML even
    ///   when what precedes its HTML (an XML declaration, a comment,
    ///   `<?php` text) makes Common Crawl identify another type.
    ///   It alone decides for records without an identified type (CC-NEWS).
    ///
    /// `None` for other responses and for malformed ones with no blank line
    /// between headers and body.
    pub fn html_page(&self) -> Option<HtmlPage<'a>> {
        let (http_headers, http_body) = split_http_response(self.http_response)?;
        // `is_some_and` is `false` for `None`, else the function's answer:
        // the `Option` read without a `match`. `||` evaluates its right
        // side only when the left is `false`, so a response identified as
        // HTML never has its headers searched.
        let is_html =
            self.identified_payload_type.is_some_and(is_html_type) || is_html_content(http_headers);
        if !is_html {
            return None;
        }
        let (charset, body) = Charset::of_html_page(http_headers, http_body);
        Some(HtmlPage { body, charset })
    }

    /// The HTTP body decoded, if the response is in UTF-16, whatever its
    /// type: the one charset whose bytes don't show its ASCII text, onion
    /// addresses included, as ASCII. A browser reads such a response
    /// decoded, and so does Common Crawl before writing a page's WET text.
    ///
    /// `None` for every other response, nearly all of them: their bytes
    /// show their addresses as they are.
    pub fn utf16_text(&self) -> Option<String> {
        let (http_headers, http_body) = split_http_response(self.http_response)?;
        match Charset::of_response(http_headers, http_body) {
            // `decode_without_bom_handling` returns a `Cow<str>` and
            // whether any byte was malformed (replaced by U+FFFD). Decoded
            // UTF-16 is always a new `String`, so `into_owned` copies
            // nothing more.
            (charset @ Charset::Declared(encoding), body) if charset.is_utf16() => {
                Some(encoding.decode_without_bom_handling(body).0.into_owned())
            }
            _ => None,
        }
    }
}

/// An HTML page of a WARC response: its HTTP body, and the charset a
/// browser reads it in.
pub struct HtmlPage<'a> {
    /// The HTTP body, without its byte-order mark if it had one.
    pub body: &'a [u8],
    /// The charset a browser reads the body in.
    pub charset: Charset,
}

/// A WET `conversion` record: page URL, crawl date and the page's visible
/// text.
///
/// Common Crawl writes one per HTML page of the matching WARC Archive,
/// copying that response's `WARC-Target-URI` and `WARC-Date`, so both are
/// the page's, as in a `WarcResponse`.
pub struct WetConversion<'a> {
    /// The `WARC-Target-URI` header.
    pub page_url: &'a str,
    /// The `WARC-Date` header.
    pub date: &'a str,
    /// The text nodes of the HTML page, without markup, HTTP headers or
    /// attribute values. Bytes, like `WarcResponse::http_response`: the
    /// extractors search bytes.
    pub text: &'a [u8],
}

/// A WAT `metadata` record made from a WARC `response` record: page URL,
/// crawl date, how the server was reached, the record's JSON, the `<head>`
/// tags ia-web-commons parsed from the page, and the response's status line
/// and headers once asked for.
pub struct WatMetadata<'a> {
    /// The `WARC-Target-URI` header, the same as the response's.
    pub page_url: &'a str,
    /// `Envelope.WARC-Header-Metadata.WARC-Date`, the response's own
    /// `WARC-Date`. The WAT record's `WARC-Date` is when the WAT was
    /// generated, not when the page was crawled.
    pub date: Cow<'a, str>,
    /// `Envelope.WARC-Header-Metadata.WARC-IP-Address`, copied from the
    /// response.
    pub ip_address: Option<Cow<'a, str>>,
    /// `Envelope.WARC-Header-Metadata.WARC-Protocol`: a string in the JSON,
    /// or an array when the response has several.
    pub protocols: Vec<Cow<'a, str>>,
    /// The whole JSON document, as bytes: onions, tracking identifiers and
    /// cryptocurrency addresses are searched in it directly, wherever they
    /// sit (HTTP headers, link URLs and texts, `<meta>` contents).
    pub json: &'a [u8],
    /// `Envelope.Payload-Metadata.HTTP-Response-Metadata.HTML-Metadata.Head`;
    /// `None` when the response is not an HTML page.
    pub head: Option<Head<'a>>,
    /// The HTTP status line and headers, read from `json` the first time
    /// they are asked for (`answer`).
    answer: OnceCell<WatAnswer<'a>>,
}

/// Finds `"WARC-Type":"response"`, which only the JSON of records made
/// from a `response` contains (Common Crawl writes it without whitespace).
///
/// ## `LazyLock`: a `static` built on first use
///
/// A `static` must be built at compile time, and `Finder::new` can't be
/// (it inspects the needle at runtime to choose a search algorithm).
/// `LazyLock` runs the closure the first time the value is used, then
/// keeps the result for the rest of the program; it is thread-safe, so
/// parse tasks on several threads share one `Finder`.
static RESPONSE_TYPE: LazyLock<memmem::Finder<'static>> =
    LazyLock::new(|| memmem::Finder::new(br#""WARC-Type":"response""#));

/// Finds the start of the Page's URL among a WAT record's copied WARC
/// headers. Only a key can read so: inside a JSON string, each `"` would be
/// written `\"`.
static TARGET_URI: LazyLock<memmem::Finder<'static>> =
    LazyLock::new(|| memmem::Finder::new(br#""WARC-Target-URI":""#));

impl<'a> WatMetadata<'a> {
    /// Read one WAT record's JSON. `None` when it was made from another
    /// WARC record type (a `request`, the WARC's own `metadata`) or is not
    /// valid JSON.
    ///
    /// Two thirds of a WAT's records are not made from a `response`; a
    /// SIMD search for `"WARC-Type":"response"` drops them without parsing
    /// their JSON. A record it does match is still checked once parsed, so
    /// the same text elsewhere in a record can't let it through.
    pub fn parse(page_url: &'a str, json: &'a [u8]) -> Option<Self> {
        RESPONSE_TYPE.find(json)?;
        let record: WatJson<'a> = serde_json::from_slice(json).ok()?;
        let envelope = record.envelope;
        if envelope.warc_header.warc_type != "response" {
            return None;
        }
        // Each level is optional: a non-HTML response has no
        // `HTML-Metadata`, an HTML page without `<head>` tags no `Head`.
        let head = envelope
            .payload
            .and_then(|payload| payload.http_response)
            .and_then(|response| response.html)
            .and_then(|html| html.head);
        Some(WatMetadata {
            page_url,
            date: envelope.warc_header.date,
            // The last one, as the record parsers keep of a WARC record.
            ip_address: envelope.warc_header.ip_address.into_values().pop(),
            protocols: envelope.warc_header.protocols.into_values(),
            json,
            head,
            answer: OnceCell::new(),
        })
    }

    /// The HTTP status line's version and the headers, in document order;
    /// nothing if they can't be read.
    ///
    /// ## `OnceCell`: parsed when needed, and once
    ///
    /// Read apart from the rest, for two reasons. A run without a kind
    /// reading headers never pays for them; and headers that aren't text
    /// (half of a surrogate pair is valid JSON syntax) give an empty list
    /// here, where they would fail the whole record in `parse` and lose the
    /// other kinds their page. `get_or_init` fills the cell through a shared
    /// `&self` on the first call, and only reads it afterwards: two kinds
    /// asking parse once.
    fn answer(&self) -> &WatAnswer<'a> {
        self.answer.get_or_init(|| {
            serde_json::from_slice::<WatAnswerJson<'a>>(self.json)
                .map(|record| {
                    let response = record.envelope.payload.http_response;
                    WatAnswer {
                        version: response
                            .message
                            .and_then(|message| message.version.into_values().pop()),
                        headers: response.headers.unwrap_or_default().0,
                    }
                })
                .unwrap_or_default()
        })
    }

    /// The JSON in two parts, before and after the Page's own URL, for the
    /// kinds that search a Page's content only: the JSON repeats the WARC
    /// headers, `WARC-Target-URI` among them.
    pub fn json_around_page_url(&self) -> [&'a [u8]; 2] {
        let Some(key) = TARGET_URI.find(self.json) else {
            return [self.json, b""];
        };
        let (before, rest) = self.json.split_at(key + TARGET_URI.needle().len());
        // The URL ends at the first `"` that is not escaped: a `\` and the
        // character after it are passed over together.
        let mut end = 0;
        while end < rest.len() && rest[end] != b'"' {
            end += if rest[end] == b'\\' { 2 } else { 1 };
        }
        [before, rest.get(end..).unwrap_or_default()]
    }
}

// ---------------------------------------------------------------------------
// WAT JSON
// ---------------------------------------------------------------------------
//
// ## Partial deserialization
//
// A WAT record describing an HTML page is a few kilobytes of JSON, most of
// it the page's links (`HTML-Metadata.Links`). The structs below declare
// only the path down to `Head` and the fields read there. `serde` skips
// every key a struct doesn't declare: it still checks that the skipped
// value is valid JSON, but builds no value from it, so the large `Links`
// array costs a scan, not a `Vec` of links. (`#[serde(deny_unknown_fields)]`
// would turn the skipping into an error.)
//
// `#[serde(rename = "...")]` maps the JSON keys, such as
// `WARC-Header-Metadata`, which are not valid Rust names.
//
// ## Borrowing from the input: `&'a` and `Cow<'a, str>`
//
// `serde_json::from_slice` can hand out strings that point into the input
// bytes instead of copying them: the struct's lifetime `'a` ties it to
// those bytes, so it can't outlive the record. A JSON string with an
// escape (`\/`, `\u00e9`) is not stored as-is in the input, though, and
// has to be decoded into a new `String`. `Cow<'a, str>` (*clone on write*)
// holds either: `Cow::Borrowed(&'a str)` for the usual unescaped string,
// `Cow::Owned(String)` for an escaped one. A plain `&'a str` field would
// make the whole record fail to parse on the first escape.
//
// `#[serde(borrow)]` asks for the borrowing. Without it, `Cow` fields
// always deserialize as `Owned`; and on a struct field whose type has a
// lifetime (`Envelope<'a>`), it passes the borrow down.
//
// The borrowing only works on a `Cow<'a, str>` field itself, not inside an
// `Option`: `Option<Cow<'a, str>>` always allocates. Optional strings below
// are therefore plain `Cow`s with `#[serde(default)]`: a missing key reads
// as `""` (`Cow::default()`, an empty `String`, which allocates nothing),
// and an empty string never matches a favicon `rel`.

/// One WAT record: only `Envelope` is read.
#[derive(Deserialize)]
struct WatJson<'a> {
    #[serde(rename = "Envelope", borrow)]
    envelope: Envelope<'a>,
}

#[derive(Deserialize)]
struct Envelope<'a> {
    #[serde(rename = "WARC-Header-Metadata", borrow)]
    warc_header: WarcHeaderMetadata<'a>,
    #[serde(rename = "Payload-Metadata", borrow)]
    payload: Option<PayloadMetadata<'a>>,
}

/// The WARC headers of the record the WAT record was made from.
#[derive(Deserialize)]
struct WarcHeaderMetadata<'a> {
    #[serde(rename = "WARC-Type", borrow)]
    warc_type: Cow<'a, str>,
    #[serde(rename = "WARC-Date", borrow)]
    date: Cow<'a, str>,
    #[serde(rename = "WARC-IP-Address", borrow, default)]
    ip_address: HeaderValue<'a>,
    #[serde(rename = "WARC-Protocol", borrow, default)]
    protocols: HeaderValue<'a>,
}

#[derive(Deserialize)]
struct PayloadMetadata<'a> {
    #[serde(rename = "HTTP-Response-Metadata", borrow)]
    http_response: Option<HttpResponseMetadata<'a>>,
}

#[derive(Deserialize)]
struct HttpResponseMetadata<'a> {
    #[serde(rename = "HTML-Metadata", borrow)]
    html: Option<HtmlMetadata<'a>>,
}

/// What the server answered, as `WatMetadata::answer` keeps it.
#[derive(Default)]
struct WatAnswer<'a> {
    /// The version in the status line, `HTTP/1.1`.
    version: Option<Cow<'a, str>>,
    /// The headers, `(name, value)`, in document order.
    headers: Vec<(Cow<'a, str>, Cow<'a, str>)>,
}

/// The path down to the HTTP status line and headers, `Response-Message` and
/// `Headers` in `Envelope.Payload-Metadata.HTTP-Response-Metadata`, read on
/// its own (`WatMetadata::answer`).
#[derive(Deserialize)]
struct WatAnswerJson<'a> {
    #[serde(rename = "Envelope", borrow)]
    envelope: AnswerEnvelope<'a>,
}

#[derive(Deserialize)]
struct AnswerEnvelope<'a> {
    #[serde(rename = "Payload-Metadata", borrow)]
    payload: AnswerPayload<'a>,
}

#[derive(Deserialize)]
struct AnswerPayload<'a> {
    #[serde(rename = "HTTP-Response-Metadata", borrow)]
    http_response: AnswerResponse<'a>,
}

#[derive(Deserialize)]
struct AnswerResponse<'a> {
    #[serde(rename = "Response-Message", borrow)]
    message: Option<ResponseMessage<'a>>,
    #[serde(rename = "Headers", borrow)]
    headers: Option<WatHeaders<'a>>,
}

/// The status line, in parts.
#[derive(Deserialize)]
struct ResponseMessage<'a> {
    #[serde(rename = "Version", borrow, default)]
    version: HeaderValue<'a>,
}

/// The HTTP headers of a WAT record, `(name, value)`, in document order.
///
/// ## A hand-written `Deserialize`
///
/// WAT writes them as one JSON object. `serde` reads an object into a
/// struct, whose fields must be known beforehand, or into a map, which
/// forgets the order of the members (`HashMap`) or sorts them (`BTreeMap`).
/// To keep the order, the `Visitor` below receives the members one by one,
/// as the parser meets them, and appends them to a `Vec`.
#[derive(Default)]
struct WatHeaders<'a>(Vec<(Cow<'a, str>, Cow<'a, str>)>);

/// `'de` is the lifetime of the JSON being read. `'de: 'a` (`'de` outlives
/// `'a`) lets the headers borrow from it.
impl<'de: 'a, 'a> Deserialize<'de> for WatHeaders<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        /// What to do with each JSON value: only an object is expected, so
        /// only `visit_map` is written, and any other value is an error.
        struct HeadersVisitor;

        impl<'de> Visitor<'de> for HeadersVisitor {
            type Value = WatHeaders<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of HTTP headers")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut members: M) -> Result<Self::Value, M::Error> {
                let mut headers = Vec::new();
                while let Some((Text(name), value)) = members.next_entry::<Text, HeaderValue>()? {
                    let values = value.into_values();
                    headers.extend(values.into_iter().map(|value| (name.clone(), value)));
                }
                Ok(WatHeaders(headers))
            }
        }

        deserializer.deserialize_map(HeadersVisitor)
    }
}

/// The value of one header, of the HTTP response (`Headers`) or of the WARC
/// record (`WARC-Protocol`).
///
/// `#[serde(untagged)]`: nothing in the JSON names the variant, so `serde`
/// tries each in turn and keeps the first that fits. `Other` fits
/// everything: a value of an unexpected type is passed over, and the other
/// headers kept.
#[derive(Deserialize)]
#[serde(untagged)]
enum HeaderValue<'a> {
    One(#[serde(borrow)] Text<'a>),
    /// A header sent several times: one member, holding its values.
    Several(#[serde(borrow)] Vec<Text<'a>>),
    Other(IgnoredAny),
}

/// The value of an absent header: `#[serde(default)]` calls it.
impl Default for HeaderValue<'_> {
    fn default() -> Self {
        HeaderValue::Other(IgnoredAny)
    }
}

impl<'a> HeaderValue<'a> {
    /// The header's values, in order: none for an unexpected type.
    fn into_values(self) -> Vec<Cow<'a, str>> {
        match self {
            HeaderValue::One(Text(value)) => vec![value],
            HeaderValue::Several(values) => values.into_iter().map(|Text(value)| value).collect(),
            HeaderValue::Other(_) => Vec::new(),
        }
    }
}

/// A JSON string borrowed from the input when it has no escape. A `Cow`
/// that is not a field, such as an object's name or an array's element, has
/// no place for `#[serde(borrow)]`: this newtype gives it one.
#[derive(Deserialize)]
struct Text<'a>(#[serde(borrow)] Cow<'a, str>);

#[derive(Deserialize)]
struct HtmlMetadata<'a> {
    #[serde(rename = "Head", borrow)]
    head: Option<Head<'a>>,
}

/// The `<head>` of an HTML page, as ia-web-commons lists it in a WAT
/// record. Attribute names are lower-cased (`rel`, `url`), values are kept
/// as written in the page, so they must still be compared
/// case-insensitively.
#[derive(Deserialize)]
pub struct Head<'a> {
    /// `<base href>`, as written; `""` when the page has none.
    #[serde(rename = "Base", borrow, default)]
    pub base: Cow<'a, str>,
    /// The `<link>` tags.
    #[serde(rename = "Link", borrow, default)]
    pub links: Vec<Link<'a>>,
    /// The `<meta>` tags.
    #[serde(rename = "Metas", borrow, default)]
    pub metas: Vec<Meta<'a>>,
}

/// One `<link>` tag.
#[derive(Deserialize)]
pub struct Link<'a> {
    /// The `rel` attribute, such as `icon`; `""` when absent.
    #[serde(borrow, default)]
    pub rel: Cow<'a, str>,
    /// The `href` attribute, as written (often relative); `""` when absent.
    #[serde(borrow, default)]
    pub url: Cow<'a, str>,
}

/// One `<meta>` tag.
#[derive(Deserialize)]
pub struct Meta<'a> {
    /// The `name` attribute, such as `msapplication-TileImage`; `""` when
    /// absent (an `http-equiv` or `property` tag).
    #[serde(borrow, default)]
    pub name: Cow<'a, str>,
    /// The `content` attribute; `""` when absent.
    #[serde(borrow, default)]
    pub content: Cow<'a, str>,
}

// ---------------------------------------------------------------------------
// HTTP Response Helpers
// ---------------------------------------------------------------------------

/// Split a WARC response body into HTTP headers and HTTP body.
///
/// WARC "response" records contain the full HTTP response:
/// ```text
/// HTTP/1.1 200 OK\r\n
/// Content-Type: text/html\r\n
/// \r\n
/// <html>...</html>
/// ```
///
/// We need the HTTP body (the HTML) for favicon extraction, and the
/// HTTP headers to check Content-Type. Returns `None` if no `\r\n\r\n`
/// separator is found (malformed response).
fn split_http_response(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let separator = memmem::find(data, b"\r\n\r\n")?;
    Some((&data[..separator], &data[separator + 4..]))
}

/// The headers in `http_headers`, the part of an HTTP response before its
/// blank line, whose first line is the status line.
///
/// A line without a `:`, or with nothing before it, is no header. Nor is one
/// starting with a space or a tab: it continues the value of the line above
/// (*folding*, dropped from HTTP since), and that value is cut at its first
/// line.
fn header_lines(http_headers: &[u8]) -> impl Iterator<Item = ResponseHeader<'_>> {
    http_headers
        .split(|&b| b == b'\n')
        .skip(1)
        .filter(|line| !line.starts_with(b" ") && !line.starts_with(b"\t"))
        .filter_map(|line| {
            let colon = memchr::memchr(b':', line).filter(|&colon| colon > 0)?;
            Some(ResponseHeader {
                name: &line[..colon],
                // The `\r` ending the line is trimmed too.
                value: line[colon + 1..].trim_ascii(),
            })
        })
}

/// Whether a type Common Crawl identified is an HTML page's: exactly
/// `text/html` or `application/xhtml+xml`, in any case.
fn is_html_type(identified: &[u8]) -> bool {
    [&b"text/html"[..], b"application/xhtml+xml"]
        .iter()
        .any(|html_type| identified.eq_ignore_ascii_case(html_type))
}

/// Check if HTTP headers indicate an HTML content type.
///
/// Looks for `Content-Type:` header containing `text/html` or `application/xhtml`.
/// Case-insensitive to handle the variety of web servers in the wild.
fn is_html_content(http_headers: &[u8]) -> bool {
    // Search for "content-type:" case-insensitively by scanning lines.
    for line in http_headers.split(|&b| b == b'\n') {
        let trimmed = if line.last() == Some(&b'\r') {
            &line[..line.len() - 1]
        } else {
            line
        };
        if trimmed.len() > 13 && trimmed[..13].eq_ignore_ascii_case(b"content-type:") {
            let value = &trimmed[13..];
            // Check for text/html or application/xhtml anywhere in the value
            // (it may include charset, e.g. "text/html; charset=utf-8").
            let lower: Vec<u8> = value.iter().map(|b| b.to_ascii_lowercase()).collect();
            // The window size comes from the needle itself: a hand-counted
            // `windows(16)` for the 17-byte "application/xhtml" never
            // matched, so XHTML pages were skipped.
            let contains = |needle: &[u8]| lower.windows(needle.len()).any(|w| w == needle);
            return contains(b"text/html") || contains(b"application/xhtml");
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// The body `html_page()` gives for a response with this
    /// `Content-Type` and body `<p>`.
    fn html_body_for(content_type: &str) -> Option<Vec<u8>> {
        let http_response = format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n\r\n<p>");
        let response = WarcResponse {
            page_url: "https://example.com/",
            date: "2025-01-01T00:00:00Z",
            identified_payload_type: None,
            ip_address: None,
            protocols: Vec::new(),
            http_response: http_response.as_bytes(),
        };
        response.html_page().map(|page| page.body.to_vec())
    }

    #[test]
    fn html_and_xhtml_responses_have_an_html_body() {
        assert_eq!(
            html_body_for("text/html; charset=utf-8").as_deref(),
            Some(&b"<p>"[..])
        );
        assert_eq!(
            html_body_for("application/xhtml+xml").as_deref(),
            Some(&b"<p>"[..])
        );
    }

    #[test]
    fn other_responses_have_no_html_body() {
        assert_eq!(html_body_for("text/plain"), None);
    }
}
