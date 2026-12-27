//! Rate-limiting guard keeping repeated 5xx failures to one `ERROR` event per quiet window.
//!
//! Because `ERROR` events forward to Sentry, an outage or hot-route defect under load would
//! otherwise exhaust event quotas rapidly. The first occurrence in a run emits `ERROR`, and
//! subsequent occurrences emit `WARN` with a `repeated` counter until the failure class has been
//! quiet for [`REPEAT_QUIET`]. Every request still emits its correlated log line.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Quiet interval after which a failure class opens a new `ERROR` run.
pub const REPEAT_QUIET: Duration = Duration::from_secs(60);

/// Maximum number of concurrent failure keys tracked in memory.
const MAX_RUNS: usize = 4_096;

/// Failure classification defining what constitutes a single deduplicated run.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Failure {
    /// 502, 503, or 504: one service-wide outage class across all routes.
    Outage,
    /// Any other 5xx or missing response (status 0): one class per `(route, status)`.
    Defect { route: Box<str>, status: u16 },
}

impl Failure {
    /// Classifies an HTTP status code, returning `None` below 500.
    pub(crate) fn of_status(route: &str, status: u16) -> Option<Self> {
        match status {
            502..=504 => Some(Self::Outage),
            500..=599 => Some(Self::Defect {
                route: route.into(),
                status,
            }),
            _ => None,
        }
    }

    /// Classifies a request that failed before producing an HTTP response.
    pub(crate) fn without_answer(route: &str) -> Self {
        Self::Defect {
            route: route.into(),
            status: 0,
        }
    }
}

/// Position of a failed request within its active run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// First occurrence in a run: emit `ERROR`.
    Opens,
    /// Subsequent occurrence within the quiet window: emit `WARN` with `repeated = n`.
    Repeats(u64),
    /// Tracking capacity reached: emit `WARN` without opening a new entry.
    NotFollowed,
}

#[derive(Debug)]
struct Run {
    last: Instant,
    repeated: u64,
}

/// Shared failure-run tracker owned by a [`crate::TelemetryHttpLayer`].
#[derive(Debug, Default)]
pub(crate) struct RepeatGuard {
    runs: Mutex<HashMap<Failure, Run>>,
}

impl RepeatGuard {
    /// Records an occurrence at `now` and returns whether it opens or repeats a run.
    pub(crate) fn place(&self, failure: Failure, now: Instant) -> Place {
        let mut runs = self.runs.lock().unwrap_or_else(PoisonError::into_inner);
        let quiet = |run: &Run| now.saturating_duration_since(run.last) >= REPEAT_QUIET;
        if let Some(run) = runs.get_mut(&failure)
            && !quiet(run)
        {
            run.last = now;
            run.repeated += 1;
            return Place::Repeats(run.repeated);
        }
        runs.retain(|_, run| !quiet(run));
        if runs.len() >= MAX_RUNS {
            return Place::NotFollowed;
        }
        runs.insert(
            failure,
            Run {
                last: now,
                repeated: 0,
            },
        );
        Place::Opens
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defect(route: &str, status: u16) -> Failure {
        Failure::of_status(route, status).expect("a failure")
    }

    #[test]
    fn only_a_5xx_is_a_failure_and_three_of_them_are_one_outage() {
        for status in [200, 302, 404, 429, 499] {
            assert_eq!(Failure::of_status("/orders", status), None);
        }
        for status in [502, 503, 504] {
            assert_eq!(Failure::of_status("/orders", status), Some(Failure::Outage));
            assert_eq!(Failure::of_status("/users", status), Some(Failure::Outage));
        }
        assert_ne!(defect("/orders", 500), defect("/orders", 501));
        assert_ne!(defect("/orders", 500), defect("/users", 500));
        assert_ne!(Failure::without_answer("/orders"), defect("/orders", 500));
    }

    #[test]
    fn the_first_answer_opens_a_run_and_the_rest_are_counted() {
        let guard = RepeatGuard::default();
        let start = Instant::now();
        assert_eq!(guard.place(defect("/orders", 500), start), Place::Opens);
        for number in 1..=1_000 {
            let now = start + Duration::from_millis(number);
            assert_eq!(
                guard.place(defect("/orders", 500), now),
                Place::Repeats(number)
            );
        }
    }

    #[test]
    fn another_route_or_status_is_a_run_of_its_own_and_an_outage_is_one_for_all_routes() {
        let guard = RepeatGuard::default();
        let now = Instant::now();
        assert_eq!(guard.place(defect("/orders", 500), now), Place::Opens);
        assert_eq!(guard.place(defect("/users", 500), now), Place::Opens);
        assert_eq!(guard.place(defect("/orders", 501), now), Place::Opens);
        assert_eq!(guard.place(defect("/orders", 500), now), Place::Repeats(1));

        assert_eq!(guard.place(defect("/orders", 503), now), Place::Opens);
        assert_eq!(guard.place(defect("/users", 502), now), Place::Repeats(1));
        assert_eq!(guard.place(defect("/users", 504), now), Place::Repeats(2));
    }

    #[test]
    fn a_run_ends_after_a_quiet_minute_and_not_after_a_fixed_one() {
        let guard = RepeatGuard::default();
        let start = Instant::now();
        let almost = REPEAT_QUIET - Duration::from_millis(1);
        assert_eq!(guard.place(Failure::Outage, start), Place::Opens);
        let mut now = start;
        for number in 1..=5 {
            now += almost;
            assert_eq!(guard.place(Failure::Outage, now), Place::Repeats(number));
        }
        now += REPEAT_QUIET;
        assert_eq!(guard.place(Failure::Outage, now), Place::Opens);
        assert_eq!(guard.place(Failure::Outage, now), Place::Repeats(1));
    }

    #[test]
    fn beyond_the_limit_a_failure_is_not_followed_until_runs_have_ended() {
        let guard = RepeatGuard::default();
        let start = Instant::now();
        for route in 0..MAX_RUNS {
            let failure = defect(&format!("/r{route}"), 500);
            assert_eq!(guard.place(failure, start), Place::Opens);
        }
        assert_eq!(
            guard.place(defect("/one-more", 500), start),
            Place::NotFollowed
        );
        assert_eq!(guard.place(defect("/r0", 500), start), Place::Repeats(1));
        let later = start + REPEAT_QUIET;
        assert_eq!(guard.place(defect("/one-more", 500), later), Place::Opens);
    }
}
