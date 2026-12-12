use std::time::Instant;

/// Simple token bucket rate limiter (bytes/sec or requests/sec).
#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: f64,
    tokens: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self {
            capacity,
            tokens: capacity,
            refill_per_sec,
            last_refill: Instant::now(),
        }
    }

    pub fn try_consume(&mut self, amount: f64) -> bool {
        self.try_consume_at(amount, Instant::now())
    }

    pub fn try_consume_at(&mut self, amount: f64, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        if self.tokens >= amount {
            self.tokens -= amount;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn token_bucket_enforces_rate_and_refills() {
        let start = Instant::now();
        let mut tb = TokenBucket::new(100.0, 50.0);
        assert!(tb.try_consume_at(60.0, start));
        assert!(!tb.try_consume_at(60.0, start));
        // After 1 second, +50 tokens => 90 tokens available
        assert!(tb.try_consume_at(60.0, start + Duration::from_secs(1)));
    }
}
