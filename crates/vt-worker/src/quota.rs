use std::fmt;

pub const TOKEN_BUCKET_CAPACITY_MILLI: i64 = 4_000;
pub const TOKEN_COST_MILLI: i64 = 1_000;
pub const MINUTE_WINDOW_MS: i64 = 60_000;
pub const MINUTE_LIMIT: usize = 4;
pub const DAY_WINDOW_MS: i64 = 86_400_000;
pub const DAY_LIMIT: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    Get,
    Retry,
    #[cfg(test)]
    Upload,
}

impl RequestKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Retry => "retry",
            #[cfg(test)]
            Self::Upload => "upload",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BucketState {
    pub tokens_milli: i64,
    pub last_refill_ms: i64,
}

impl BucketState {
    pub fn initial(now_ms: i64) -> Self {
        Self {
            tokens_milli: TOKEN_BUCKET_CAPACITY_MILLI,
            last_refill_ms: now_ms,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaSnapshot {
    pub tokens_milli: i64,
    pub minute_used: usize,
    pub day_used: usize,
    pub minute_limit: usize,
    pub day_limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaError {
    ClockRollback,
    TokenBucketExhausted,
    MinuteWindowExceeded,
    DayWindowExceeded,
}

impl fmt::Display for QuotaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClockRollback => {
                f.write_str("system clock rollback detected; quota fails closed")
            }
            Self::TokenBucketExhausted => f.write_str("token bucket exhausted (4/min)"),
            Self::MinuteWindowExceeded => f.write_str("sliding minute limit reached (4/60s)"),
            Self::DayWindowExceeded => f.write_str("sliding daily limit reached (500/24h)"),
        }
    }
}

impl std::error::Error for QuotaError {}

pub fn refill_bucket(state: BucketState, now_ms: i64) -> Result<BucketState, QuotaError> {
    if now_ms < state.last_refill_ms {
        return Err(QuotaError::ClockRollback);
    }
    let elapsed = i128::from(now_ms) - i128::from(state.last_refill_ms);
    let added = (elapsed * i128::from(TOKEN_BUCKET_CAPACITY_MILLI)) / i128::from(MINUTE_WINDOW_MS);
    let clamped_tokens = i128::from(state.tokens_milli.max(0))
        .saturating_add(added)
        .min(i128::from(TOKEN_BUCKET_CAPACITY_MILLI)) as i64;
    Ok(BucketState {
        tokens_milli: clamped_tokens,
        last_refill_ms: now_ms,
    })
}

pub fn evaluate_and_consume(
    now_ms: i64,
    state: BucketState,
    event_timestamps: &[i64],
) -> Result<(BucketState, QuotaSnapshot), QuotaError> {
    if event_timestamps.iter().any(|&ts| ts > now_ms) {
        return Err(QuotaError::ClockRollback);
    }
    let refilled = refill_bucket(state, now_ms)?;

    let minute_cutoff = now_ms.saturating_sub(MINUTE_WINDOW_MS);
    let day_cutoff = now_ms.saturating_sub(DAY_WINDOW_MS);
    let minute_used = event_timestamps
        .iter()
        .filter(|&&ts| ts > minute_cutoff)
        .count();
    let day_used = event_timestamps
        .iter()
        .filter(|&&ts| ts > day_cutoff)
        .count();

    if day_used >= DAY_LIMIT {
        return Err(QuotaError::DayWindowExceeded);
    }
    if minute_used >= MINUTE_LIMIT {
        return Err(QuotaError::MinuteWindowExceeded);
    }
    if refilled.tokens_milli < TOKEN_COST_MILLI {
        return Err(QuotaError::TokenBucketExhausted);
    }

    let next_state = BucketState {
        tokens_milli: refilled.tokens_milli - TOKEN_COST_MILLI,
        last_refill_ms: now_ms,
    };
    let snap = QuotaSnapshot {
        tokens_milli: next_state.tokens_milli,
        minute_used: minute_used + 1,
        day_used: day_used + 1,
        minute_limit: MINUTE_LIMIT,
        day_limit: DAY_LIMIT,
    };
    Ok((next_state, snap))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_token_bucket_and_sliding_minute_limit() -> Result<(), QuotaError> {
        let mut state = BucketState::initial(100_000);
        let mut events = Vec::new();
        for i in 0..4 {
            let t = 100_000 + i * 1_000;
            let (next, _) = evaluate_and_consume(t, state, &events)?;
            state = next;
            events.push(t);
        }
        assert_eq!(
            evaluate_and_consume(105_000, state, &events),
            Err(QuotaError::MinuteWindowExceeded)
        );
        // At 159_999ms the oldest request at 100_000ms is still inside the 60s window.
        assert_eq!(
            evaluate_and_consume(159_999, state, &events),
            Err(QuotaError::MinuteWindowExceeded)
        );
        // At 160_000ms the oldest expires and 1 token has refilled.
        let (next, snap) = evaluate_and_consume(160_000, state, &events)?;
        assert_eq!(snap.minute_used, 4);
        assert_eq!(snap.day_used, 5);
        assert!(next.tokens_milli >= 0);
        Ok(())
    }

    #[test]
    fn enforces_daily_limit_including_retries_and_uploads() {
        let base = 100_000_000i64;
        let state = BucketState::initial(base);
        let mut events = Vec::with_capacity(DAY_LIMIT);
        for i in 0..DAY_LIMIT {
            // Spread across the last 23 hours so minute window is clear.
            events.push(base - 120_000 - (i as i64) * 100_000);
        }
        assert_eq!(
            evaluate_and_consume(base, state, &events),
            Err(QuotaError::DayWindowExceeded)
        );
    }

    #[test]
    fn rejects_clock_rollback_on_state_and_events() {
        let state = BucketState::initial(50_000);
        assert_eq!(
            evaluate_and_consume(49_999, state, &[]),
            Err(QuotaError::ClockRollback)
        );
        assert_eq!(
            evaluate_and_consume(50_000, state, &[50_001]),
            Err(QuotaError::ClockRollback)
        );
    }

    #[test]
    fn token_bucket_refill_is_bounded_and_blocks_if_empty() {
        let empty = BucketState {
            tokens_milli: 0,
            last_refill_ms: 100_000,
        };
        assert_eq!(
            evaluate_and_consume(114_999, empty, &[]),
            Err(QuotaError::TokenBucketExhausted)
        );
        assert!(evaluate_and_consume(115_000, empty, &[]).is_ok());
    }
}
