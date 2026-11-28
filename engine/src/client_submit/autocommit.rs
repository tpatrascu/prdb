//! Shared autocommit retry/connection-reuse primitives, used by both
//! `prdb-bench`'s in-process query runner (`client_sql_runner`) and
//! `prdb-client`'s interactive SQL mode, so there is exactly one
//! implementation of "reuse an authenticated connection across consecutive
//! autocommit statements for one principal" and "retry an OCC write-write
//! conflict with backoff".

use std::time::Duration;

use super::SubmissionClient;

/// An authenticated connection held open across consecutive autocommit
/// statements, keyed by which principal it's authenticated as. Never reused
/// across a credential change -- the wire protocol authenticates the whole
/// connection to one principal, so reusing it for a different principal's
/// statement would authorize that statement under the wrong identity.
pub struct PersistentAutocommitConnection {
    pub token_id: [u8; 16],
    pub client: SubmissionClient,
}

/// Maximum number of attempts for `retry_autocommit_conflict`, including the
/// first.
pub const MAX_CONFLICT_ATTEMPTS: u32 = 10;

/// The backoff schedule here is anchored to local transaction-commit
/// latency, not network-call latency: an OCC conflict resolves as soon as
/// the winning transaction's commit finishes (microseconds to a few
/// milliseconds here, per the engine's own commit-latency histogram), so
/// this starts far smaller and caps far lower than a typical API-retry
/// schedule would. The first backoff delay, in `retry_autocommit_conflict`.
const INITIAL_BACKOFF: Duration = Duration::from_millis(1);
/// The backoff delay never grows past this.
const MAX_BACKOFF: Duration = Duration::from_millis(8);

/// Retry `attempt` up to `max_attempts` times while it reports a conflict
/// (per `is_conflict`), calling `on_retry` with the 1-based attempt number
/// just completed and the attempt cap before each backoff sleep. Returns the
/// first non-conflict result, or the last attempt's result if every attempt
/// reported a conflict.
///
/// The very first retry (after the first attempt) fires immediately with no
/// delay -- by the time a conflict is observed, the transaction that won is
/// usually already committed, so there is nothing to wait for yet. From the
/// second retry onward, delays double from `INITIAL_BACKOFF` up to
/// `MAX_BACKOFF`, each with full jitter (a random delay in `[0, cap]`
/// rather than the deterministic cap): sustained hot-row contention means
/// several losing writers retry at once, and jitter desynchronizes them
/// instead of letting them collide again in lockstep.
pub fn retry_autocommit_conflict<T, E>(
    max_attempts: u32,
    mut attempt: impl FnMut(u32) -> Result<T, E>,
    is_conflict: impl Fn(&T) -> bool,
    mut on_retry: impl FnMut(u32, u32),
) -> Result<T, E> {
    let mut backoff_cap = INITIAL_BACKOFF;
    for attempt_number in 1..=max_attempts.max(1) {
        let result = attempt(attempt_number)?;
        if attempt_number < max_attempts && is_conflict(&result) {
            on_retry(attempt_number, max_attempts);
            if attempt_number > 1 {
                std::thread::sleep(jittered_delay(backoff_cap));
                backoff_cap = (backoff_cap * 2).min(MAX_BACKOFF);
            }
            continue;
        }
        return Ok(result);
    }
    unreachable!("the loop above always returns on its last iteration")
}

/// A random delay in `[0, cap]` (full jitter), falling back to `cap` itself
/// if a randomness source isn't available.
fn jittered_delay(cap: Duration) -> Duration {
    let mut byte = [0u8; 1];
    let fraction = if getrandom::fill(&mut byte).is_ok() {
        u64::from(byte[0])
    } else {
        255
    };
    Duration::from_micros((cap.as_micros() as u64).saturating_mul(fraction) / 255)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn jittered_delay_never_exceeds_its_cap() {
        for _ in 0..200 {
            let cap = MAX_BACKOFF;
            let delay = jittered_delay(cap);
            assert!(delay <= cap, "{delay:?} exceeded cap {cap:?}");
        }
    }

    #[test]
    fn first_retry_has_no_delay_then_backoff_grows_and_caps() {
        let timestamps: std::sync::Mutex<Vec<std::time::Instant>> =
            std::sync::Mutex::new(Vec::new());
        let result: Result<u32, String> = retry_autocommit_conflict(
            6,
            |attempt| {
                timestamps.lock().unwrap().push(std::time::Instant::now());
                Ok(attempt)
            },
            |value| *value < 6,
            |_attempt, _max| {},
        );
        assert_eq!(result, Ok(6));
        let timestamps = timestamps.into_inner().unwrap();
        assert_eq!(timestamps.len(), 6);
        // Attempt 1 -> 2 is the immediate retry: no deliberate delay.
        assert!(
            timestamps[1].duration_since(timestamps[0]) < Duration::from_millis(5),
            "first retry should not back off"
        );
        // From attempt 2 onward, each gap should stay within a small
        // multiple of MAX_BACKOFF -- loose bounds to avoid timing flakiness
        // while still catching a regression back to a large/no-cap policy.
        for window in timestamps[1..].windows(2) {
            let gap = window[1].duration_since(window[0]);
            assert!(
                gap < MAX_BACKOFF * 4,
                "backoff gap {gap:?} exceeded a small multiple of the {MAX_BACKOFF:?} cap"
            );
        }
    }

    #[test]
    fn stops_immediately_on_a_non_conflict_result() {
        let calls = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let result: Result<u32, String> = retry_autocommit_conflict(
            10,
            |_attempt| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(1u32)
            },
            |value| *value == 0,
            |_attempt, _max| {
                retries.fetch_add(1, Ordering::SeqCst);
            },
        );
        assert_eq!(result, Ok(1));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(retries.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn retries_while_conflicting_then_returns_the_first_success() {
        let calls = AtomicU32::new(0);
        let retries = AtomicU32::new(0);
        let result: Result<u32, String> = retry_autocommit_conflict(
            10,
            |attempt| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(attempt)
            },
            |value| *value < 3,
            |_attempt, _max| {
                retries.fetch_add(1, Ordering::SeqCst);
            },
        );
        assert_eq!(result, Ok(3));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(retries.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn returns_the_last_attempt_once_retries_are_exhausted() {
        let calls = AtomicU32::new(0);
        let result: Result<u32, String> = retry_autocommit_conflict(
            3,
            |attempt| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(attempt)
            },
            |_value| true,
            |_attempt, _max| {},
        );
        assert_eq!(result, Ok(3));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn propagates_an_error_immediately_without_retrying() {
        let calls = AtomicU32::new(0);
        let result: Result<u32, &'static str> = retry_autocommit_conflict(
            10,
            |_attempt| {
                calls.fetch_add(1, Ordering::SeqCst);
                Err("boom")
            },
            |_value: &u32| true,
            |_attempt, _max| {},
        );
        assert_eq!(result, Err("boom"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
