# Common Crawl extraction

Pulls small, typed pieces of information (such as `.onion` addresses and favicons) out of Common Crawl's published web archives, reading each part of a Crawl once for every Artifact kind requested.

## Language

### Common Crawl data

**Dataset**:
One Common Crawl collection with its own set of available Formats: `CC-MAIN` (general web crawls, WARC + WAT + WET) or `CC-NEWS` (news articles, WARC only).

**Crawl**:
One release of the `CC-MAIN` Dataset, identified like `CC-MAIN-2026-34`.

**Segment**:
Common Crawl's own grouping of files inside a Crawl (100 per Crawl, 1,000 files each per Format), identified like `1786091384908.68`.
_Avoid_: using it for a single file

**Shard**:
One file-level part of a Dataset, identified like `CC-MAIN-20260807101845-20260807131845-00000` or `CC-NEWS-20251001064107-04363`, published as one Archive per Format the Dataset offers.
_Avoid_: segment, WARC file, archive

**Format**:
One of the three forms Common Crawl publishes the same pages in: WARC (raw HTTP responses), WAT (JSON metadata extracted from them), WET (plain text extracted from them).
_Avoid_: archive type, input type, file type

**Archive**:
One downloadable Common Crawl file: one Shard in one Format.
_Avoid_: WARC (when any Format is meant), segment

**Record**:
One entry of an Archive, with its own headers and body. One Page spans several Records of a WARC (its request, response and metadata); each Format reads one type of Record and passes over the rest.
_Avoid_: entry, item; record for a Page

### Extraction

**Artifact kind**:
A category of information that can be requested: `onion` (`.onion` address), `favicon` (favicon URL), `inline-favicon` (favicon image embedded in the page as a `data:` URI), `tracking-id` (identifier of an analytics or advertising account), `cryptocurrency` (cryptocurrency address whose checksum is right), `server-banner` (software a server names in its `Server` or `X-Powered-By` header), `cookie-name` (name of a cookie a server sets), `hhhash` (hash of the names of a server's response headers, in order), `ip-address` (IP address the crawler reached a server at).
_Avoid_: data point, feature, target, observable

**Artifact**:
One value of an Artifact kind found in a crawled page, in the response headers it came with or in what the crawler noted of the connection, such as one `.onion` address, one favicon URL, one inline favicon image (identified by the SHA-256 of its bytes), one tracking identifier (`GTM-AB12CD3`), one cryptocurrency address, written after its currency (`bitcoin:<address>`), one server banner, written after its header (`server:nginx`), one cookie name (`PHPSESSID`), one hash of header names (`hhh:2:<sha256>`), or one IP address (`192.0.2.7`).
_Avoid_: match, result

**Page**:
One URL crawled in one Shard, with the date it was crawled; the same URL in another Shard is another Page.
_Avoid_: item, document, record

**Host**:
The hostname of a Page's URL, in lower case, without scheme or port: `https://Example.com:8443/a` and `http://example.com/b` are on one Host.
_Avoid_: domain, site, server

**Sighting**:
One occurrence of an Artifact: a Page Sighting or a Host Sighting. Each Artifact kind has one of the two, never both.
_Avoid_: source, occurrence

**Page Sighting**:
A Sighting of an Artifact found in a Page's content: the Page it was seen on, which gives when that Page was crawled and the Shard it came from.
_Avoid_: page record

**Host Sighting**:
A Sighting of an Artifact describing the server rather than a Page's content (its address, its response headers): the Host that answered and the day it did. It keeps neither the Page nor the Shard.
_Avoid_: observation, host record

**Format requirement**:
The Format combinations able to serve an Artifact kind, from the one that finds the most to the one that finds the least; for example `onion` is served by WARC alone or, finding less, by WAT and WET together.
_Avoid_: mapping, minimum format

**Plan**:
The Formats read for one Shard: for each requested Artifact kind, the first combination of its Format requirement that the Shard's Dataset offers.
_Avoid_: strategy

### Running

**Slice**:
A contiguous range of a paths file's lines, given to one run; running the same command again covers the same lines.
_Avoid_: range, chunk, partition (and slice for a Shard)

**Job**:
One Shard being downloaded and parsed; a run has a bounded number of Jobs going at once, each starting the next Shard when its own is done.
_Avoid_: task, worker

**Ramp**:
The start of a run where Jobs are added one at a time, while each new one still raises the total download rate, until a limit; it sets the run's Bandwidth cap and number of Jobs, both kept to the end of the run.
_Avoid_: probe, check run, resources check

**Bandwidth cap**:
The download rate that all of a run's Jobs together never exceed: a share of the highest rate its Ramp saw, leaving the rest of the link to whatever else uses it.
_Avoid_: throttle (that is Common Crawl's own limit), rate limit

**Given-up Archive**:
An Archive that failed to download or parse, for a reason that repeats (such as a 404, bytes corrupt at the source, or a bug its bytes trigger), on enough runs that no Plan reading it is scheduled again.
_Avoid_: hopeless Shard, dead Archive, failed Archive
