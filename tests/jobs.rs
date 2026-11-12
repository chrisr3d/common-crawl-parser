// Tests for the number of Jobs a run lets go at once.
//
// `spawn_each` runs each Shard's future as a Job, as many at once as its
// `Jobs` allow. The Ramp changes that number while they run: adding Jobs
// starts more Shards at once; removing some lets the running ones finish
// their Shard, and starts no new one until fewer run than the new number.
//
// The futures here stand for Shards: each counts itself running, and waits
// for the test to let it finish. The clock is paused, so `settle` lets
// every task run as far as it can, at no cost in real time.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cc_extract::{Jobs, spawn_each};
use futures::StreamExt;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

/// Shards that count how many of them started and finished, each waiting
/// to be let finish.
#[derive(Clone)]
struct Shards {
    started: Arc<AtomicUsize>,
    finished: Arc<AtomicUsize>,
    /// One permit per Shard let finish.
    finish: Arc<Semaphore>,
}

impl Shards {
    fn new() -> Self {
        Shards {
            started: Arc::default(),
            finished: Arc::default(),
            finish: Arc::new(Semaphore::new(0)),
        }
    }

    /// Run `count` Shards through `spawn_each`, as many at once as `jobs`
    /// allow, in a task of their own; the handle returns how many finished.
    fn run(&self, count: usize, jobs: &Jobs) -> JoinHandle<usize> {
        let futures: Vec<_> = (0..count).map(|_| self.shard()).collect();
        let finished = spawn_each(futures, jobs.clone());
        tokio::spawn(finished.count())
    }

    /// One Shard: started, then finished once let.
    fn shard(&self) -> impl Future<Output = ()> + Send + 'static {
        let shards = self.clone();
        async move {
            shards.started.fetch_add(1, Ordering::SeqCst);
            shards.finish.acquire().await.unwrap().forget();
            shards.finished.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Let `count` running Shards finish.
    async fn let_finish(&self, count: usize) {
        self.finish.add_permits(count);
        settle().await;
    }

    fn started(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }

    fn running(&self) -> usize {
        self.started() - self.finished.load(Ordering::SeqCst)
    }
}

/// Let every task run until each waits for something: on a paused clock, a
/// sleep ends only once nothing else can run.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(1)).await;
}

#[tokio::test(start_paused = true)]
async fn with_n_jobs_at_most_n_shards_run_at_once() {
    let shards = Shards::new();
    let jobs = Jobs::new(2, 4);
    let run = shards.run(6, &jobs);
    settle().await;
    assert_eq!(shards.running(), 2);

    // One finished, the next started.
    shards.let_finish(1).await;
    assert_eq!((shards.running(), shards.started()), (2, 3));

    shards.let_finish(5).await;
    assert_eq!(run.await.unwrap(), 6);
}

#[tokio::test(start_paused = true)]
async fn adding_jobs_starts_more_shards_at_once() {
    let shards = Shards::new();
    let jobs = Jobs::new(1, 4);
    let run = shards.run(6, &jobs);
    settle().await;
    assert_eq!(shards.running(), 1);

    jobs.add(2);
    settle().await;
    assert_eq!(shards.running(), 3);

    shards.let_finish(6).await;
    assert_eq!(run.await.unwrap(), 6);
}

#[tokio::test(start_paused = true)]
async fn removing_jobs_lets_the_running_finish_and_starts_none_until_fewer_run() {
    let shards = Shards::new();
    let jobs = Jobs::new(3, 4);
    let run = shards.run(6, &jobs);
    settle().await;
    assert_eq!(shards.running(), 3);

    // Down to 1 Job: none of the 3 running is cut.
    jobs.remove(2);
    settle().await;
    assert_eq!(shards.running(), 3);

    // 2, then 1 left running: no Shard starts.
    shards.let_finish(1).await;
    assert_eq!((shards.running(), shards.started()), (2, 3));
    shards.let_finish(1).await;
    assert_eq!((shards.running(), shards.started()), (1, 3));

    // None left running: the next Shard starts, one at a time from now on.
    shards.let_finish(1).await;
    assert_eq!((shards.running(), shards.started()), (1, 4));
    shards.let_finish(1).await;
    assert_eq!((shards.running(), shards.started()), (1, 5));

    shards.let_finish(2).await;
    assert_eq!(run.await.unwrap(), 6);
}

/// The Ramp asks whether a Shard is left to start: `started` counts the
/// Shards that started, not those waiting for a Job.
#[tokio::test(start_paused = true)]
async fn jobs_count_the_shards_started() {
    let shards = Shards::new();
    let jobs = Jobs::new(2, 4);
    let run = shards.run(3, &jobs);
    settle().await;
    assert_eq!(jobs.started(), 2);

    shards.let_finish(3).await;
    assert_eq!(jobs.started(), 3);
    assert_eq!(run.await.unwrap(), 3);
}
