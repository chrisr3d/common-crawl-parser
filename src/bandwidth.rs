// Bandwidth: the Bandwidth cap downloads are paced under
//
// `BandwidthCap` is a token bucket shared by every download of a run: each
// chunk of a body takes its bytes from it, and waits as long as the cap
// needs to have let them through.

use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

/// A Bandwidth cap: a rate that the downloads drawing from it together
/// never exceed.
///
/// ## A token bucket, kept as a time
///
/// A token bucket fills with one token per byte at the cap's rate; each
/// byte received takes one, and a download finding too few waits until the
/// bucket holds enough. Rather than counting tokens and refilling them, this
/// one keeps the instant at which all the bytes taken so far are paid for
/// (`paid_until`): taking n bytes moves it n / rate seconds later, and the
/// download waits until then. Bytes taken by several downloads queue up one
/// after the other, so together they keep to the rate.
///
/// A chunk's bytes are taken once received: its size is unknown before.
/// The wait holds the next read back; meanwhile the connection's buffers
/// fill up and TCP tells the server to stop sending, so the link itself
/// carries no more than the cap.
///
/// ## Never near the read timeout
///
/// A download whose body is left unread for the HTTP client's read timeout
/// fails. So no wait lasts longer than `longest_wait`, the bytes beyond
/// forgiven: a cap too low to hold that way (one 400 KB chunk, the most the
/// client hands out, per `longest_wait` and download) is exceeded, rather
/// than failing every download.
///
/// ## `std::sync::Mutex` in async code
///
/// The lock is held for a few operations, never across an `.await`: a
/// blocking `Mutex` suits that, and costs less than tokio's own, made to be
/// held across `.await`s. `lock` fails only if a thread panicked holding
/// it.
///
/// ## `tokio::time::Instant`
///
/// `std::time::Instant`, read from tokio's clock, which tests can pause.
pub struct BandwidthCap {
    /// The cap, in bytes per second.
    rate: f64,
    /// The longest one `take` may wait.
    longest_wait: Duration,
    /// When the bytes taken so far are paid for, at the cap.
    paid_until: Mutex<Instant>,
}

impl BandwidthCap {
    /// A cap of `bytes_per_second`, whose waits never last longer than
    /// `longest_wait`.
    pub fn new(bytes_per_second: f64, longest_wait: Duration) -> Self {
        BandwidthCap {
            rate: bytes_per_second,
            longest_wait,
            paid_until: Mutex::new(Instant::now()),
        }
    }

    /// Take `bytes` just received: wait until the cap has let them through.
    pub async fn take(&self, bytes: usize) {
        // The lock is released at the end of this block, before the wait:
        // other downloads take their bytes meanwhile, each after the ones
        // before.
        let due = {
            let mut paid_until = self
                .paid_until
                .lock()
                .expect("no take panics holding the lock");
            let now = Instant::now();
            // `checked_sub`: an `Instant` before the clock's own start can't
            // be made, and `now - CATCH_UP` would panic then; `None` instead.
            let catch_up_from = now.checked_sub(CATCH_UP).unwrap_or(now);
            let start = (*paid_until).max(catch_up_from);
            // Never before `start`: each `paid_until` set so far is at most
            // the `latest` of an earlier take, so before this one's.
            let latest = now + self.longest_wait;
            // In seconds, compared before any `Duration` is made of them:
            // making one of more seconds than a `u64` holds panics.
            let cost = bytes as f64 / self.rate;
            *paid_until = if cost < latest.saturating_duration_since(start).as_secs_f64() {
                start + Duration::from_secs_f64(cost)
            } else {
                latest
            };
            *paid_until
        };
        tokio::time::sleep_until(due).await;
    }
}

/// How long the cap may have gone unused and still be made up for. A wait
/// ends a little after its time (the timer counts in milliseconds, and a
/// busy thread wakes late): the next bytes then start from when the ones
/// before were paid for, not from now, and the cap loses nothing. Time
/// unused for longer is lost: after a pause, the downloads get at most
/// this long's worth of bytes ahead of the cap.
pub const CATCH_UP: Duration = Duration::from_millis(50);

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// 1 MB/s, in round bytes: 50,000 bytes take 50 ms.
    const RATE: f64 = 1_000_000.0;
    const CHUNK: usize = 50_000;
    const LONGEST_WAIT: Duration = Duration::from_secs(6);

    /// On a paused clock, `sleep` returns as soon as nothing else can run,
    /// the clock moved to its end: these tests wait no real time, and their
    /// durations are exact.
    #[tokio::test(start_paused = true)]
    async fn bytes_through_a_cap_take_their_size_over_the_rate() {
        let cap = BandwidthCap::new(RATE, LONGEST_WAIT);
        let started = Instant::now();

        for _ in 0..100 {
            cap.take(CHUNK).await;
        }

        // 5,000,000 bytes at 1,000,000 per second.
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(4_950) && elapsed <= Duration::from_millis(5_050),
            "{elapsed:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn downloads_drawing_from_one_cap_keep_to_it_together() {
        let cap = Arc::new(BandwidthCap::new(RATE, LONGEST_WAIT));
        let started = Instant::now();

        let downloads: Vec<_> = (0..4)
            .map(|_| {
                let cap = Arc::clone(&cap);
                tokio::spawn(async move {
                    for _ in 0..25 {
                        cap.take(CHUNK).await;
                    }
                })
            })
            .collect();
        for download in downloads {
            download.await.unwrap();
        }

        // 4 downloads of 1,250,000 bytes: 5 s in all, not 1.25 s each.
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(4_950) && elapsed <= Duration::from_millis(5_050),
            "{elapsed:?}"
        );
    }

    /// The lowest cap a Ramp can set: 1 byte in a 5 s step, 1 % of it. The
    /// others: a slow link, and the cap of the other tests.
    const LOW_CAPS: [f64; 3] = [0.002, 10_000.0, RATE];

    /// However low the cap, no wait lasts longer than `longest_wait`, so a
    /// paced download is never left unread anywhere near its read timeout:
    /// a cap too low to hold so is exceeded, rather than failing every
    /// download.
    #[tokio::test(start_paused = true)]
    async fn no_wait_lasts_longer_than_the_longest_whatever_the_cap() {
        for rate in LOW_CAPS {
            let cap = Arc::new(BandwidthCap::new(rate, LONGEST_WAIT));
            let downloads: Vec<_> = (0..4)
                .map(|_| {
                    let cap = Arc::clone(&cap);
                    tokio::spawn(async move {
                        let mut longest = Duration::ZERO;
                        // The biggest chunks the HTTP client hands out.
                        for _ in 0..3 {
                            let started = Instant::now();
                            cap.take(400_000).await;
                            longest = longest.max(started.elapsed());
                        }
                        longest
                    })
                })
                .collect();
            for download in downloads {
                let longest = download.await.unwrap();
                assert!(longest <= LONGEST_WAIT, "{longest:?} at {rate} bytes/s");
            }
        }
    }
}
