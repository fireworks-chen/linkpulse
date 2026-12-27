use std::time::{Duration, Instant};

use linkpulse_proto::BusStreamKind;

/// Token-bucket byte limiter protecting interactive `Control` and `Terminal` streams
/// from head-of-line starvation during bulk `Transfer` workloads.
#[derive(Debug)]
pub struct TokenBucketLimiter {
    rate_bytes_per_sec: u64,
    burst_bytes: u64,
    available_bytes: f64,
    last_refill: Instant,
}

impl TokenBucketLimiter {
    pub fn new(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        let burst = burst_bytes.max(1);
        Self {
            rate_bytes_per_sec: rate_bytes_per_sec.max(1),
            burst_bytes: burst,
            available_bytes: burst as f64,
            last_refill: Instant::now(),
        }
    }

    pub fn try_acquire(&mut self, bytes: u64) -> Duration {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.available_bytes = (self.available_bytes + elapsed * self.rate_bytes_per_sec as f64)
            .min(self.burst_bytes as f64);
        let needed = bytes as f64;
        if self.available_bytes >= needed {
            self.available_bytes -= needed;
            Duration::ZERO
        } else {
            let deficit = needed - self.available_bytes;
            self.available_bytes = 0.0;
            Duration::from_secs_f64(deficit / self.rate_bytes_per_sec as f64)
        }
    }
}

/// Priority scheduler metadata for `:48191` logical streams.
#[derive(Debug, Default)]
pub struct StreamScheduler;

impl StreamScheduler {
    pub const fn priority_of(kind: BusStreamKind) -> u8 {
        kind.priority()
    }
}
