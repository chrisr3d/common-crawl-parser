// The Ramp: how a run with `--bandwidth-share` sets its Bandwidth cap and
// its number of Jobs
//
// The run starts with one Job. Every few seconds, the Ramp reads the total
// download rate of the step just ended (the bytes all Jobs received during
// it, over its duration) and adds one Job, until the first limit: the most
// Jobs allowed, no Shard left to start, a Job that raised the rate by less
// than 10 %, or a download failure that may say too many Jobs run at once.
// It then caps the bandwidth at a share of the highest rate it saw, and
// lowers the Jobs to what reaching that cap needs; both hold to the end of
// the run.
//
// `decide` takes each decision from the steps seen, and nothing else: a
// pure function, tested on its own. `run` measures the steps, alongside
// the Jobs, and carries the decisions out.

use std::time::{Duration, Instant};

use crate::{HttpClient, Jobs};

/// How long each step of the Ramp lasts.
pub const STEP: Duration = Duration::from_secs(5);

/// Bytes in the MB rates are printed in: 2^20, as every size the run
/// prints.
const MB: f64 = 1_048_576.0;

/// How the Ramp ended.
pub struct RampEnd {
    pub settled: Settled,
    /// When it ended, and the bytes all downloads had received by then:
    /// where the run's rate under the cap starts.
    pub ended: Instant,
    pub received: u64,
}

/// Run the Ramp over the Jobs of a run of `shards` Shards, started with
/// one Job allowed: every `STEP`, read the rate of the downloads through
/// `client`, and add a Job, until `decide` stops. Then lower the Jobs, and
/// cap the bandwidth at `share` % of the highest rate, both for the rest of
/// the run. Prints each step, and what the Ramp set.
///
/// `client` and `jobs` are clones, owned: the Ramp runs in a task of its
/// own, which borrows nothing.
pub async fn run(client: HttpClient, jobs: Jobs, shards: usize, share: u8) -> RampEnd {
    let mut steps: Vec<Step> = Vec::new();
    loop {
        let started = Instant::now();
        let received = client.bytes_received();
        let failures = client.overload_failures();
        tokio::time::sleep(STEP).await;
        let step = Step {
            jobs: steps.len() + 1,
            rate: (client.bytes_received() - received) as f64 / started.elapsed().as_secs_f64(),
            failed: client.overload_failures() > failures,
        };
        eprintln!(
            "Ramp: {} Job(s), {:.1} MB/s{}",
            step.jobs,
            step.rate / MB,
            if step.failed {
                ", a download failed"
            } else {
                ""
            }
        );
        steps.push(step);

        let settled = match decide(&steps, jobs.most(), jobs.started() < shards, share) {
            Next::AddJob => {
                jobs.add(1);
                continue;
            }
            Next::Stop(settled) => settled,
        };
        jobs.remove(step.jobs - settled.jobs);
        if let Some(cap) = settled.cap {
            client.cap_bandwidth(cap);
        }
        eprintln!("Ramp stopped: {}", stop_reason(settled.why, step.jobs));
        match settled.cap {
            Some(cap) => eprintln!(
                "Bandwidth cap: {:.1} MB/s ({} % of {:.1} MB/s, the highest rate seen), with {} \
                 Job(s)\n",
                cap / MB,
                share,
                settled.highest / MB,
                settled.jobs
            ),
            None => eprintln!(
                "No Bandwidth cap: no byte received during the Ramp; {} Job(s)\n",
                settled.jobs
            ),
        }
        return RampEnd {
            settled,
            ended: Instant::now(),
            received: client.bytes_received(),
        };
    }
}

/// Why the Ramp stopped, `jobs` Jobs allowed in its last step.
fn stop_reason(why: Stop, jobs: usize) -> String {
    match why {
        Stop::MostJobs => format!("{jobs} Job(s), the most allowed"),
        Stop::NoShardLeft => format!("{jobs} Job(s), no Shard left to start"),
        Stop::Plateau => {
            format!("Job {jobs} raised the rate by less than {PLATEAU_GAIN} %, dropped")
        }
        Stop::Failure => format!("a download failed with {jobs} Jobs, Job {jobs} dropped"),
    }
}

/// One step of the Ramp, as measured at its end.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Step {
    /// The Jobs allowed to run during the step.
    pub jobs: usize,
    /// The bytes all downloads received during the step, per second.
    pub rate: f64,
    /// Whether a download failed during the step in a way that may say too
    /// many run at once.
    pub failed: bool,
}

/// What the Ramp does after a step.
#[derive(Debug, PartialEq)]
pub enum Next {
    /// Add one Job, and measure one more step.
    AddJob,
    /// Stop, and run on with these values.
    Stop(Settled),
}

/// Where the Ramp stopped, and what it set for the rest of the run.
#[derive(Debug, PartialEq)]
pub struct Settled {
    pub why: Stop,
    /// The highest step rate seen, in bytes per second.
    pub highest: f64,
    /// The Bandwidth cap, in bytes per second; `None` when no byte arrived
    /// during the whole Ramp.
    pub cap: Option<f64>,
    /// The Jobs for the rest of the run.
    pub jobs: usize,
}

/// Why the Ramp stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The most Jobs allowed run: `-j`, as lowered by the CPU and memory
    /// caps.
    MostJobs,
    /// Every Shard has started: one more Job would have nothing to do.
    NoShardLeft,
    /// The Job just added raised the rate by less than 10 %: it is dropped.
    Plateau,
    /// A download failed, in a way that may say too many, with 2 Jobs or
    /// more: the Job just added is dropped.
    Failure,
}

/// A Job raising the rate by less than this, in percent, ends the Ramp.
const PLATEAU_GAIN: f64 = 10.0;

/// What the Ramp does after the last of `steps`, given the `most_jobs`
/// allowed, whether a Shard is left to start, and the `share` (in percent)
/// of the highest rate the cap is set to.
///
/// ## Slice patterns
///
/// `[.., previous, latest]` matches a slice of 2 elements or more, binding
/// its last two; `..` stands for any number before them. A slice of one
/// step matches `_` instead: the first Job has no step to compare with.
pub fn decide(steps: &[Step], most_jobs: usize, shard_left: bool, share: u8) -> Next {
    let latest = steps.last().expect("the Ramp decides after a step");
    // Compared as products: `previous * 1.1` would be rounded, and 110 MB/s
    // after 100 read as less.
    let plateau = match steps {
        [.., previous, latest] => latest.rate * 100.0 < previous.rate * (100.0 + PLATEAU_GAIN),
        _ => false,
    };
    // First what the step says of the Job just added, then whether another
    // one can be added.
    let why = if latest.failed && latest.jobs >= 2 {
        Stop::Failure
    } else if plateau {
        Stop::Plateau
    } else if latest.jobs >= most_jobs {
        Stop::MostJobs
    } else if !shard_left {
        Stop::NoShardLeft
    } else {
        return Next::AddJob;
    };
    Next::Stop(settle(steps, why, share))
}

/// The values the Ramp sets, stopping after `steps` for `why`.
///
/// The cap is `share` % of the highest step rate. The Jobs are the fewest
/// whose step reached it, plus one for the time each Job spends parsing
/// rather than downloading, but never more than where the Ramp stopped.
/// With no byte received at all, there is no rate to share: no cap, and
/// the Jobs stay where the Ramp stopped.
fn settle(steps: &[Step], why: Stop, share: u8) -> Settled {
    let latest = steps.last().expect("the Ramp settles after a step");
    let stopped_at = match why {
        Stop::Plateau | Stop::Failure => latest.jobs - 1,
        Stop::MostJobs | Stop::NoShardLeft => latest.jobs,
    };
    // `Iterator::max` needs `Ord`, a total order, which `f64` lacks (NaN
    // compares to nothing): `fold` keeps the larger of each pair instead.
    let highest = steps.iter().map(|step| step.rate).fold(0.0, f64::max);
    if highest > 0.0 {
        // `share / 100` first: 100 % gives 1.0, and the cap is exactly the
        // highest rate, which that step then reaches.
        let cap = highest * (f64::from(share) / 100.0);
        let reaching = steps
            .iter()
            .filter(|step| step.rate >= cap)
            .map(|step| step.jobs)
            .min()
            .expect("the step of the highest rate reaches the cap");
        Settled {
            why,
            highest,
            cap: Some(cap),
            jobs: (reaching + 1).min(stopped_at),
        }
    } else {
        Settled {
            why,
            highest,
            cap: None,
            jobs: stopped_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Steps of 1, 2, 3... Jobs, at these rates in MB/s, none failed.
    fn steps(rates: &[f64]) -> Vec<Step> {
        rates
            .iter()
            .enumerate()
            .map(|(index, &rate)| Step {
                jobs: index + 1,
                rate: rate * MB,
                failed: false,
            })
            .collect()
    }

    #[test]
    fn a_job_raising_the_rate_by_10_percent_is_kept_and_another_added() {
        assert_eq!(decide(&steps(&[100.0]), 16, true, 75), Next::AddJob);
        assert_eq!(decide(&steps(&[100.0, 110.0]), 16, true, 75), Next::AddJob);
    }

    /// The third Job raised the rate from 95 to 100 MB/s: dropped, the run
    /// goes on with 2. The cap is 75 % of 100 MB/s.
    #[test]
    fn a_job_raising_the_rate_by_less_than_10_percent_is_dropped() {
        assert_eq!(
            decide(&steps(&[50.0, 95.0, 100.0]), 16, true, 75),
            Next::Stop(Settled {
                why: Stop::Plateau,
                highest: 100.0 * MB,
                cap: Some(75.0 * MB),
                jobs: 2,
            })
        );
    }

    /// With one Job, a failure says nothing about too many Jobs: the Ramp
    /// measures on with the next Shard.
    #[test]
    fn a_failure_with_one_job_is_ignored() {
        let mut steps = steps(&[50.0]);
        steps[0].failed = true;

        assert_eq!(decide(&steps, 16, true, 75), Next::AddJob);
    }

    /// The second Job raised the rate, but a download failed: dropped, the
    /// run goes on with 1. The cap is 75 % of the highest rate, that step's.
    #[test]
    fn a_failure_with_two_jobs_or_more_drops_the_job_just_added() {
        let mut steps = steps(&[50.0, 96.0]);
        steps[1].failed = true;

        assert_eq!(
            decide(&steps, 16, true, 75),
            Next::Stop(Settled {
                why: Stop::Failure,
                highest: 96.0 * MB,
                cap: Some(72.0 * MB),
                jobs: 1,
            })
        );
    }

    #[test]
    fn the_ramp_stops_at_the_most_jobs_allowed() {
        assert_eq!(
            decide(&steps(&[50.0, 95.0, 140.0]), 3, true, 75),
            Next::Stop(Settled {
                why: Stop::MostJobs,
                highest: 140.0 * MB,
                cap: Some(105.0 * MB),
                jobs: 3,
            })
        );
    }

    #[test]
    fn the_ramp_stops_when_no_shard_is_left_to_start() {
        assert_eq!(
            decide(&steps(&[50.0]), 16, false, 75),
            Next::Stop(Settled {
                why: Stop::NoShardLeft,
                highest: 50.0 * MB,
                cap: Some(37.5 * MB),
                jobs: 1,
            })
        );
    }

    /// Shards already downloaded receive nothing: no rate to compare, so no
    /// plateau, and no rate to share, so no cap. The Jobs stay where the
    /// Ramp stopped, as a run without the Ramp would have them.
    #[test]
    fn no_byte_received_sets_no_cap() {
        assert_eq!(decide(&steps(&[0.0, 0.0]), 3, true, 75), Next::AddJob);
        assert_eq!(
            decide(&steps(&[0.0, 0.0, 0.0]), 3, true, 75),
            Next::Stop(Settled {
                why: Stop::MostJobs,
                highest: 0.0,
                cap: None,
                jobs: 3,
            })
        );
    }

    #[test]
    fn a_share_of_100_caps_at_the_highest_rate() {
        assert_eq!(
            decide(&steps(&[50.0, 80.0]), 2, true, 100),
            Next::Stop(Settled {
                why: Stop::MostJobs,
                highest: 80.0 * MB,
                cap: Some(80.0 * MB),
                jobs: 2,
            })
        );
    }

    /// Half of 210 MB/s is first reached with 3 Jobs: 4 then, one more for
    /// the time each Job parses rather than downloads.
    #[test]
    fn jobs_are_the_fewest_reaching_the_cap_plus_one() {
        assert_eq!(
            decide(
                &steps(&[40.0, 80.0, 120.0, 160.0, 200.0, 210.0]),
                16,
                true,
                50
            ),
            Next::Stop(Settled {
                why: Stop::Plateau,
                highest: 210.0 * MB,
                cap: Some(105.0 * MB),
                jobs: 4,
            })
        );
    }

    /// The cap, all of 105 MB/s, is reached only by the third Job, dropped:
    /// the run goes on with the 2 Jobs where the Ramp stopped, not 4.
    #[test]
    fn the_extra_job_never_exceeds_where_the_ramp_stopped() {
        assert_eq!(
            decide(&steps(&[50.0, 100.0, 105.0]), 16, true, 100),
            Next::Stop(Settled {
                why: Stop::Plateau,
                highest: 105.0 * MB,
                cap: Some(105.0 * MB),
                jobs: 2,
            })
        );
    }
}
