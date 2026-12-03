//! Deadlines: the caller's bound on a whole query, and the end of one
//! transport attempt within it.

use std::future::Future;
use std::time::{Duration, Instant};

/// Whether `deadline` has passed. A deadline that has passed counts even
/// before a timer fires, so an attempt cut short by it is not retried
/// (dnsdata-go `contextDone`).
pub(crate) fn expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d)
}

/// The end of one transport attempt: now plus `timeout`, or `deadline`
/// if that is sooner.
pub(crate) fn attempt_end(timeout: Duration, deadline: Option<Instant>) -> Instant {
    let end = Instant::now() + timeout;
    deadline.map_or(end, |d| d.min(end))
}

/// Runs `f` until `at`: `None` when `at` comes first (and `f` is dropped).
pub(crate) async fn run_until<F: Future>(at: Instant, f: F) -> Option<F::Output> {
    tokio::time::timeout_at(tokio::time::Instant::from_std(at), f)
        .await
        .ok()
}

/// Runs `f` until `deadline`, or to its end when there is none: `None`
/// when the deadline comes first.
pub(crate) async fn run_until_deadline<F: Future>(
    deadline: Option<Instant>,
    f: F,
) -> Option<F::Output> {
    match deadline {
        Some(d) => run_until(d, f).await,
        None => Some(f.await),
    }
}
