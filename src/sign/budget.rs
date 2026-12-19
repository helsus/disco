//! The signature budget: at most `per_hour` signatures in any hour and `per_day` in any day.

use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::time::Duration;

use tokio::time::Instant;

pub(super) const HOUR: Duration = Duration::from_hours(1);
pub(super) const DAY: Duration = Duration::from_hours(24);
/// A bucket counts until a day after its last possible signature, so a day never holds
/// more than `per_day`.
const DAY_BUCKETS: Duration = Duration::from_hours(25);

/// `None` for no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Limits {
    pub(crate) per_hour: Option<NonZeroU32>,
    pub(crate) per_day: Option<NonZeroU32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Window {
    Hour,
    Day,
}

impl Window {
    fn name(self) -> &'static str {
        match self {
            Self::Hour => "hour",
            Self::Day => "day",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Level {
    Half,
    Ninety,
    Reached,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Took {
    /// The hour's and the day's new marks.
    pub(super) marks: [Option<Mark>; 2],
    /// The full window a renewal's test signature went past.
    pub(super) past: Option<Window>,
}

/// A usage level newly reached: `Half` or `Ninety` of a window's limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Mark {
    pub(super) window: Window,
    pub(super) used: u32,
    pub(super) level: Level,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Spend {
    Request,
    /// A profile for one address: only while more than the reserve is left.
    Own,
    /// A changed `[sign]` file's test signature, until it loads.
    Renewal,
}

/// What `take` refused: the wait, and the window if news.
pub(super) type Full = (Duration, Option<Window>);

/// The cap is on cost, so it is exact across all clients, not a token bucket that lets a
/// burst and a refill both into one window.
#[derive(Debug)]
pub(super) struct Budget {
    limits: Limits,
    /// Kept only with `per_hour`.
    taken: VecDeque<Instant>,
    /// Hourly buckets; kept only with `per_day`.
    day: VecDeque<(Instant, u32)>,
    /// Each level logs at most once an hour.
    logged: [[Option<Instant>; 3]; 2],
    /// The last test signature let past the limits.
    forced: Option<Instant>,
}

impl Budget {
    pub(super) fn new(limits: Limits) -> Self {
        Self {
            limits,
            taken: VecDeque::new(),
            day: VecDeque::new(),
            logged: [[None; 3]; 2],
            forced: None,
        }
    }

    pub(super) fn limits(&self) -> Limits {
        self.limits
    }

    /// A renewal may go past the limits once an hour, so an attacker keeping the budget
    /// spent cannot hold it off until the old pair expires. Not every tick: files rewritten
    /// in place would bill each one.
    pub(super) fn take(&mut self, now: Instant, spend: Spend) -> Result<Took, Full> {
        self.expire(now);
        if spend == Spend::Own && self.reserved() {
            return Err((Duration::ZERO, None));
        }
        let mut past = None;
        if let Some((wait, window)) = self.check(now) {
            let allowance = self.forced.map_or(Duration::ZERO, |t| {
                (t + HOUR).saturating_duration_since(now)
            });
            // Reached news only on a request's refusal: its wait is the one profiles see.
            match spend {
                Spend::Renewal if allowance.is_zero() => {
                    self.forced = Some(now);
                    past = Some(window);
                }
                Spend::Renewal => return Err((wait.min(allowance), None)),
                Spend::Request | Spend::Own => {
                    let news = self.news(window, Level::Reached, now).then_some(window);
                    return Err((wait, news));
                }
            }
        }
        if self.limits.per_hour.is_some() {
            self.taken.push_back(now);
        }
        if self.limits.per_day.is_some() {
            match self.day.back_mut() {
                Some((start, n)) if now.saturating_duration_since(*start) < HOUR => {
                    *n = n.saturating_add(1);
                }
                _ => self.day.push_back((now, 1)),
            }
        }
        Ok(Took {
            marks: [
                self.mark(now, Window::Hour, self.limits.per_hour, self.hour_used()),
                self.mark(now, Window::Day, self.limits.per_day, self.day_used()),
            ],
            past,
        })
    }

    /// The full window and the wait until it has room; the longer one when both are full,
    /// so the 503 says when a retry can work. After a forced renewal more than one
    /// signature must leave.
    fn check(&self, now: Instant) -> Option<(Duration, Window)> {
        let hour = self.limits.per_hour.and_then(|max| {
            let over = self.hour_used().checked_sub(max.get())?;
            let &t = self.taken.get(usize::try_from(over).ok()?)?;
            Some((t + HOUR).saturating_duration_since(now))
        });
        let day = self.limits.per_day.and_then(|max| {
            let over = self.day_used().checked_sub(max.get())?;
            let mut left = 0u32;
            let &(t, _) = self.day.iter().find(|&&(_, n)| {
                left = left.saturating_add(n);
                left > over
            })?;
            Some((t + DAY_BUCKETS).saturating_duration_since(now))
        });
        match (hour, day) {
            (None, None) => None,
            (Some(h), Some(d)) if d > h => Some((d, Window::Day)),
            (Some(h), _) => Some((h, Window::Hour)),
            (None, Some(d)) => Some((d, Window::Day)),
        }
    }

    fn mark(
        &mut self,
        now: Instant,
        window: Window,
        max: Option<NonZeroU32>,
        used: u32,
    ) -> Option<Mark> {
        let max = max?.get();
        // 90% first: at a limit of 1 both marks are the one signature, and it warns.
        let level = if used == max - max / 10 {
            Level::Ninety
        } else if used == max.div_ceil(2) {
            Level::Half
        } else {
            return None;
        };
        self.news(window, level, now).then_some(Mark {
            window,
            used,
            level,
        })
    }

    /// Whether a window is down to its reserve, a tenth of its limit, kept for the shared
    /// profiles.
    fn reserved(&self) -> bool {
        let low = |max: Option<NonZeroU32>, used: u32| {
            max.is_some_and(|m| used.saturating_add(m.get().div_ceil(10)) >= m.get())
        };
        low(self.limits.per_hour, self.hour_used()) || low(self.limits.per_day, self.day_used())
    }

    fn hour_used(&self) -> u32 {
        u32::try_from(self.taken.len()).unwrap_or(u32::MAX)
    }

    fn day_used(&self) -> u32 {
        self.day.iter().map(|&(_, n)| n).sum()
    }

    fn expire(&mut self, now: Instant) {
        while self
            .taken
            .front()
            .is_some_and(|&t| now.saturating_duration_since(t) >= HOUR)
        {
            self.taken.pop_front();
        }
        while self
            .day
            .front()
            .is_some_and(|&(t, _)| now.saturating_duration_since(t) >= DAY_BUCKETS)
        {
            self.day.pop_front();
        }
    }

    /// True if `level` of `window` was not logged in the last hour, and marks it.
    fn news(&mut self, window: Window, level: Level, now: Instant) -> bool {
        let w = match window {
            Window::Hour => 0,
            Window::Day => 1,
        };
        let l = match level {
            Level::Half => 0,
            Level::Ninety => 1,
            Level::Reached => 2,
        };
        due(&mut self.logged[w][l], now, HOUR)
    }
}

impl Limits {
    /// Logs a take, after the lock it was taken under: a stalled log pipe must not block
    /// other signers. Passes `T` through; the wait if refused.
    pub(super) fn log<T>(self, taken: Result<(T, Took), Full>) -> Result<T, Duration> {
        match taken {
            Ok((value, took)) => {
                self.log_took(took);
                Ok(value)
            }
            Err((wait, news)) => {
                if let Some(window) = news {
                    self.log_reached(window, wait);
                }
                Err(wait)
            }
        }
    }

    fn log_took(self, Took { marks, past }: Took) {
        if let Some(window) = past {
            let window = window.name();
            tracing::warn!(
                max_per_hour = self.per_hour,
                max_per_day = self.per_day,
                window,
                "renewal test signature past the {window} limit"
            );
        }
        for Mark {
            window,
            used,
            level,
        } in marks.into_iter().flatten()
        {
            let max = match window {
                Window::Hour => self.per_hour,
                Window::Day => self.per_day,
            };
            let window = window.name();
            match level {
                // 90% warns, so an alert can come before the 503s.
                Level::Ninety | Level::Reached => {
                    tracing::warn!(used, max, window, "signatures in the last {window}");
                }
                Level::Half => tracing::info!(used, max, window, "signatures in the last {window}"),
            }
        }
    }

    fn log_reached(self, window: Window, wait: Duration) {
        tracing::warn!(
            max_per_hour = self.per_hour,
            max_per_day = self.per_day,
            window = window.name(),
            retry_after = secs_up(wait),
            "signature limit reached; Apple profiles get 503 until it refills"
        );
    }
}

/// For logging at most once per `every`: true, and updates `last`, when due.
pub(super) fn due(last: &mut Option<Instant>, now: Instant, every: Duration) -> bool {
    let due = last.is_none_or(|t| now.saturating_duration_since(t) >= every);
    if due {
        *last = Some(now);
    }
    due
}

/// Whole seconds, rounded up: a client told to come back sooner would be refused again.
pub(super) fn secs_up(d: Duration) -> u64 {
    d.as_secs() + u64::from(d.subsec_nanos() > 0)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::time::Duration;

    use tokio::time::Instant;

    use super::{Budget, Level, Limits, Mark, Spend, Took, Window, due};

    fn took(marks: [Option<Mark>; 2]) -> Took {
        Took { marks, past: None }
    }

    fn mark(window: Window, used: u32, level: Level) -> Mark {
        Mark {
            window,
            used,
            level,
        }
    }

    fn limits(per_hour: u32, per_day: u32) -> Limits {
        Limits {
            per_hour: NonZeroU32::new(per_hour),
            per_day: NonZeroU32::new(per_day),
        }
    }

    #[test]
    fn own_profiles_leave_a_tenth_of_each_limit() {
        let start = Instant::now();
        for (limits, own) in [(limits(20, 0), 18), (limits(0, 10), 9), (limits(1, 0), 0)] {
            let mut budget = Budget::new(limits);
            for _ in 0..own {
                assert!(budget.take(start, Spend::Own).is_ok(), "{limits:?}");
            }
            assert_eq!(
                budget.take(start, Spend::Own),
                Err((Duration::ZERO, None)),
                "{limits:?}"
            );
            assert!(budget.take(start, Spend::Request).is_ok(), "{limits:?}");
        }
        let mut budget = Budget::new(Limits::default());
        assert!((0..100).all(|_| budget.take(start, Spend::Own).is_ok()));
    }

    #[test]
    fn limit_allows_at_most_the_count_in_any_hour() {
        let start = Instant::now();
        let min = Duration::from_mins;
        let hour = |used, level| Ok(took([Some(mark(Window::Hour, used, level)), None]));
        let reached = |m| Err((min(m), Some(Window::Hour)));
        let quiet = |m| Err((min(m), None));
        let mut budget = Budget::new(limits(3, 0));
        let mut take = |at| budget.take(at, Spend::Request);
        assert_eq!(take(start), Ok(took([None, None])));
        assert_eq!(take(start + min(10)), hour(2, Level::Half));
        assert_eq!(take(start + min(20)), hour(3, Level::Ninety));
        assert_eq!(take(start + min(30)), reached(30));
        assert_eq!(take(start + min(50)), quiet(10));
        assert_eq!(take(start + min(60)), Ok(took([None, None])));
        assert_eq!(take(start + min(65)), quiet(5));
        assert_eq!(take(start + min(70)), Ok(took([None, None])));
        let later = start + Duration::from_hours(3);
        assert_eq!(take(later), Ok(took([None, None])));
        assert_eq!(take(later), hour(2, Level::Half));
        assert_eq!(take(later), hour(3, Level::Ninety));
        assert_eq!(take(later + min(59)), reached(1));
        let renew = |budget: &mut Budget, at| budget.take(at, Spend::Renewal);
        assert_eq!(
            renew(&mut budget, later + min(59)),
            Ok(Took {
                marks: [None, None],
                past: Some(Window::Hour),
            })
        );
        assert_eq!(renew(&mut budget, later + min(59)), quiet(1));
        assert_eq!(
            budget.take(later + min(60), Spend::Request),
            hour(2, Level::Half)
        );
    }

    #[test]
    fn limit_allows_at_most_the_count_in_any_day() {
        let start = Instant::now();
        let hours = Duration::from_hours;
        let day = |used, level| Ok(took([None, Some(mark(Window::Day, used, level))]));
        let mut budget = Budget::new(limits(0, 2));
        let mut take = |at| budget.take(at, Spend::Request);
        assert_eq!(take(start), day(1, Level::Half));
        assert_eq!(take(start + hours(5)), day(2, Level::Ninety));
        // Counted in hourly buckets, each kept until no signature in it is within a day.
        let reached = |h| Err((hours(h), Some(Window::Day)));
        assert_eq!(take(start + hours(6)), reached(19));
        assert_eq!(take(start + hours(25)), day(2, Level::Ninety));
        assert_eq!(take(start + hours(26)), reached(4));
    }

    #[test]
    fn limit_reports_both_windows() {
        let start = Instant::now();
        let min = Duration::from_mins;
        let mut budget = Budget::new(limits(1, 1));
        assert_eq!(
            budget.take(start, Spend::Request),
            Ok(took([
                Some(mark(Window::Hour, 1, Level::Ninety)),
                Some(mark(Window::Day, 1, Level::Ninety)),
            ]))
        );
        // Both full: the longer wait, so a retry at Retry-After can work.
        assert_eq!(
            budget.take(start + min(1), Spend::Request),
            Err((min(25 * 60 - 1), Some(Window::Day)))
        );
    }

    #[test]
    fn a_renewal_spends_its_allowance_only_past_the_limits() {
        let start = Instant::now();
        let min = Duration::from_mins;
        let mut budget = Budget::new(limits(0, 1));
        let mut renew = |at| budget.take(at, Spend::Renewal);
        let full = Some(mark(Window::Day, 1, Level::Ninety));
        assert_eq!(renew(start), Ok(took([None, full])));
        assert_eq!(
            renew(start + min(1)),
            Ok(Took {
                marks: [None, None],
                past: Some(Window::Day),
            })
        );
        // Its refusal leaves the limit's WARN to requests, whose wait is the real one.
        assert_eq!(renew(start + min(2)), Err((min(59), None)));
        assert_eq!(
            budget.take(start + min(3), Spend::Request),
            Err((min(25 * 60 - 3), Some(Window::Day)))
        );
    }

    #[test]
    fn a_request_after_a_forced_renewal_waits_for_room_and_logs_the_limit() {
        let start = Instant::now();
        let min = Duration::from_mins;
        let mut budget = Budget::new(limits(2, 0));
        budget.take(start, Spend::Request).map(drop).ok();
        budget.take(start + min(10), Spend::Request).map(drop).ok();
        let forced = budget.take(start + min(20), Spend::Renewal);
        assert_eq!(forced.map(|t| t.past), Ok(Some(Window::Hour)));
        // Three in the hour: room only once two have left, and the limit is still news.
        assert_eq!(
            budget.take(start + min(30), Spend::Request),
            Err((min(40), Some(Window::Hour)))
        );
    }

    #[test]
    fn due_is_true_once_a_period() {
        let start = Instant::now();
        let every = Duration::from_mins(1);
        let mut last = None;
        assert!(due(&mut last, start, every));
        assert!(!due(&mut last, start + every / 2, every));
        assert!(due(&mut last, start + every, every));
    }
}
