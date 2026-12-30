use std::cmp::Ordering as CmpOrdering;
use std::collections::BinaryHeap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use linkpulse_proto::{BusFrame, BusStreamKind};
use tokio::sync::watch;

use crate::foundation::FoundationError;

/// Maximum serialized JSON payload size of a single `:48191` bus frame (4 MiB).
pub const MAX_BUS_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum chunk size written per pacing step on low-priority `Transfer` streams so
/// interactive `Control` / `Events` / `Terminal` frames never experience head-of-line blocking.
pub const TRANSFER_CHUNK_BYTES: usize = 16 * 1024;

/// Encodes a [`BusFrame`] into a 4-byte big-endian length-prefixed JSON wire frame.
pub fn encode_bus_frame(frame: &BusFrame) -> Result<Bytes, FoundationError> {
    let payload = serde_json::to_vec(frame)
        .map_err(|err| FoundationError::Protocol(format!("序列化总线帧失败: {err}")))?;
    if payload.is_empty() || payload.len() > MAX_BUS_FRAME_BYTES {
        return Err(FoundationError::Protocol(format!(
            "总线帧大小越界: {} bytes (上限 {})",
            payload.len(),
            MAX_BUS_FRAME_BYTES
        )));
    }
    let mut out = BytesMut::with_capacity(4 + payload.len());
    out.put_u32(payload.len() as u32);
    out.put_slice(&payload);
    Ok(out.freeze())
}

/// Incremental length-prefixed JSON frame decoder handling arbitrary HTTP/2 DATA chunk boundaries.
#[derive(Debug)]
pub struct FrameDecoder {
    buf: BytesMut,
    max_frame_bytes: usize,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::with_max_frame_bytes(MAX_BUS_FRAME_BYTES)
    }

    pub fn with_max_frame_bytes(max_frame_bytes: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            max_frame_bytes: max_frame_bytes.max(1),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<(), FoundationError> {
        let max_buffered = self.max_frame_bytes.saturating_add(4);
        if self.buf.len().saturating_add(chunk.len()) > max_buffered * 2 {
            return Err(FoundationError::Protocol(
                "总线帧接收缓冲区超过安全上限".to_string(),
            ));
        }
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    pub fn next_frame(&mut self) -> Result<Option<BusFrame>, FoundationError> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if len == 0 || len > self.max_frame_bytes {
            return Err(FoundationError::Protocol(format!(
                "收到非法长度的总线帧: {len} bytes (上限 {})",
                self.max_frame_bytes
            )));
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        self.buf.advance(4);
        let payload = self.buf.split_to(len);
        let frame = serde_json::from_slice::<BusFrame>(&payload)
            .map_err(|err| FoundationError::Protocol(format!("反序列化总线帧失败: {err}")))?;
        Ok(Some(frame))
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

/// Exact GCRA (Generic Cell Rate Algorithm) virtual-arrival-time byte limiter protecting
/// interactive `Control` and `Terminal` streams from head-of-line starvation during bulk
/// `Transfer` workloads without float drift or post-sleep refill bypass.
#[derive(Debug)]
pub struct TokenBucketLimiter {
    rate_bytes_per_sec: u64,
    burst_bytes: u64,
    origin: Instant,
    /// Virtual arrival time (nanoseconds since `origin`) at which the bucket becomes full again.
    tat_ns: u128,
}

impl TokenBucketLimiter {
    pub fn new(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        Self::new_at(rate_bytes_per_sec, burst_bytes, Instant::now())
    }

    pub(crate) fn new_at(rate_bytes_per_sec: u64, burst_bytes: u64, origin: Instant) -> Self {
        let burst = burst_bytes.max(1);
        Self {
            rate_bytes_per_sec: rate_bytes_per_sec.max(1),
            burst_bytes: burst,
            origin,
            tat_ns: 0,
        }
    }

    pub fn rate_bytes_per_sec(&self) -> u64 {
        self.rate_bytes_per_sec
    }

    pub fn burst_bytes(&self) -> u64 {
        self.burst_bytes
    }

    fn duration_ns_for_bytes(&self, bytes: u64) -> u128 {
        if bytes == 0 {
            return 0;
        }
        (bytes as u128)
            .saturating_mul(1_000_000_000u128)
            .div_ceil(self.rate_bytes_per_sec as u128)
    }

    /// Reserves `bytes` at timestamp `now`, returning `(wait_duration, cost_ns, new_tat_ns)`.
    pub(crate) fn try_acquire_at(&mut self, bytes: u64, now: Instant) -> (Duration, u128, u128) {
        if bytes == 0 {
            return (Duration::ZERO, 0, self.tat_ns);
        }
        let now_ns = now.saturating_duration_since(self.origin).as_nanos();
        let cost_ns = self.duration_ns_for_bytes(bytes);
        let burst_ns = self.duration_ns_for_bytes(self.burst_bytes);
        let base_tat = self.tat_ns.max(now_ns);
        let new_tat = base_tat.saturating_add(cost_ns);
        self.tat_ns = new_tat;
        let ready_at = new_tat.saturating_sub(burst_ns);
        let wait_ns = ready_at.saturating_sub(now_ns);
        let wait = Duration::from_nanos(wait_ns.min(u64::MAX as u128) as u64);
        (wait, cost_ns, new_tat)
    }

    /// Refunds only the still-unelapsed tail of a cancelled reservation so cancelled waiters do
    /// not starve subsequent transfers and stale drops cannot credit elapsed idle time.
    pub(crate) fn release_reservation_at(
        &mut self,
        reserved_ns: u128,
        reserved_tat_ns: u128,
        now: Instant,
    ) {
        if reserved_ns == 0 {
            return;
        }
        let now_ns = now.saturating_duration_since(self.origin).as_nanos();
        let unelapsed = reserved_tat_ns.saturating_sub(now_ns).min(reserved_ns);
        self.tat_ns = self.tat_ns.saturating_sub(unelapsed);
    }

    pub fn try_acquire(&mut self, bytes: u64) -> Duration {
        self.try_acquire_at(bytes, Instant::now()).0
    }
}

/// Concurrency, interactive reservation, and `Transfer` token-bucket settings for `:48191`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamSchedulerConfig {
    /// Total maximum simultaneous logical streams across all kinds.
    pub max_concurrent_streams: usize,
    /// Dedicated upper bound on simultaneous bulk `Transfer` streams.
    pub max_transfer_streams: usize,
    /// Slots reserved exclusively for high-priority `Control`/`Events`/`Terminal` streams.
    pub interactive_reserve_slots: usize,
    /// Token-bucket sustained rate for `Transfer` streams (bytes/sec).
    pub transfer_rate_bytes_per_sec: u64,
    /// Token-bucket burst allowance for `Transfer` streams (bytes).
    pub transfer_burst_bytes: u64,
}

impl Default for StreamSchedulerConfig {
    fn default() -> Self {
        Self {
            max_concurrent_streams: 64,
            max_transfer_streams: 4,
            interactive_reserve_slots: 8,
            transfer_rate_bytes_per_sec: 16 * 1024 * 1024,
            transfer_burst_bytes: 512 * 1024,
        }
    }
}

#[derive(Debug, Default)]
struct SchedulerCounters {
    active_total: usize,
    active_by_kind: [usize; 6],
}

fn kind_index(kind: BusStreamKind) -> usize {
    match kind {
        BusStreamKind::Control => 0,
        BusStreamKind::Events => 1,
        BusStreamKind::Terminal => 2,
        BusStreamKind::Clipboard => 3,
        BusStreamKind::Forward => 4,
        BusStreamKind::Transfer => 5,
    }
}

/// RAII stream concurrency permit automatically released when the logical stream ends.
#[derive(Debug)]
pub struct StreamPermit {
    kind: BusStreamKind,
    counters: Arc<Mutex<SchedulerCounters>>,
}

impl StreamPermit {
    pub fn kind(&self) -> BusStreamKind {
        self.kind
    }
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        let mut guard = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        guard.active_total = guard.active_total.saturating_sub(1);
        let idx = kind_index(self.kind);
        guard.active_by_kind[idx] = guard.active_by_kind[idx].saturating_sub(1);
    }
}

/// Priority scheduler, concurrency admission controller, and `Transfer` token-bucket limiter
/// for `:48191` logical streams.
#[derive(Debug)]
pub struct StreamScheduler {
    config: StreamSchedulerConfig,
    counters: Arc<Mutex<SchedulerCounters>>,
    transfer_limiter: Arc<Mutex<TokenBucketLimiter>>,
    transfer_throttled_count: AtomicU64,
    rejected_concurrency_count: AtomicU64,
}

impl Default for StreamScheduler {
    fn default() -> Self {
        Self::new(StreamSchedulerConfig::default())
    }
}

impl StreamScheduler {
    pub fn new(config: StreamSchedulerConfig) -> Self {
        let normalized = StreamSchedulerConfig {
            max_concurrent_streams: config.max_concurrent_streams.max(1),
            max_transfer_streams: config.max_transfer_streams.max(1),
            interactive_reserve_slots: config
                .interactive_reserve_slots
                .min(config.max_concurrent_streams.saturating_sub(1)),
            transfer_rate_bytes_per_sec: config.transfer_rate_bytes_per_sec.max(1),
            transfer_burst_bytes: config.transfer_burst_bytes.max(1),
        };
        Self {
            config: normalized,
            counters: Arc::new(Mutex::new(SchedulerCounters::default())),
            transfer_limiter: Arc::new(Mutex::new(TokenBucketLimiter::new(
                normalized.transfer_rate_bytes_per_sec,
                normalized.transfer_burst_bytes,
            ))),
            transfer_throttled_count: AtomicU64::new(0),
            rejected_concurrency_count: AtomicU64::new(0),
        }
    }

    pub const fn priority_of(kind: BusStreamKind) -> u8 {
        kind.priority()
    }

    /// Returns `true` for interactive high-priority streams (`Control`, `Events`, `Terminal`).
    pub const fn is_high_priority(kind: BusStreamKind) -> bool {
        kind.priority() <= BusStreamKind::Terminal.priority()
    }

    pub fn config(&self) -> StreamSchedulerConfig {
        self.config
    }

    /// Attempts to admit a new logical stream according to concurrency caps and interactive
    /// priority slot reservation.
    pub fn try_acquire_stream(&self, kind: BusStreamKind) -> Result<StreamPermit, FoundationError> {
        let mut guard = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        let idx = kind_index(kind);

        if guard.active_total >= self.config.max_concurrent_streams {
            self.rejected_concurrency_count
                .fetch_add(1, Ordering::Relaxed);
            return Err(FoundationError::Transport(format!(
                "总线并发流数量已达上限 ({})",
                self.config.max_concurrent_streams
            )));
        }

        if !Self::is_high_priority(kind) {
            let bulk_limit = self
                .config
                .max_concurrent_streams
                .saturating_sub(self.config.interactive_reserve_slots);
            if guard.active_total >= bulk_limit {
                self.rejected_concurrency_count
                    .fetch_add(1, Ordering::Relaxed);
                return Err(FoundationError::Transport(format!(
                    "非高优先级流 {:?} 受限于交互保留配额 (bulk_limit={bulk_limit})",
                    kind
                )));
            }
        }

        if kind == BusStreamKind::Transfer
            && guard.active_by_kind[idx] >= self.config.max_transfer_streams
        {
            self.rejected_concurrency_count
                .fetch_add(1, Ordering::Relaxed);
            return Err(FoundationError::Transport(format!(
                "文件传输并发流数量已达上限 ({})",
                self.config.max_transfer_streams
            )));
        }

        guard.active_total += 1;
        guard.active_by_kind[idx] += 1;
        Ok(StreamPermit {
            kind,
            counters: Arc::clone(&self.counters),
        })
    }

    /// Acquires `bytes` from the `Transfer` GCRA limiter, sleeping when throttled while
    /// remaining immediately cancellable by `cancel_rx` (refunding unused reserved budget on
    /// cancellation or future drop).
    pub async fn acquire_transfer_bytes(
        &self,
        bytes: u64,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<(), FoundationError> {
        if *cancel_rx.borrow() {
            return Err(FoundationError::Revoked(
                "会话已撤销，中止文件传输".to_string(),
            ));
        }
        let (wait, reserved_ns, reserved_tat_ns) = {
            let mut limiter = self
                .transfer_limiter
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            limiter.try_acquire_at(bytes, Instant::now())
        };
        if wait.is_zero() {
            return Ok(());
        }

        struct ReservationGuard<'a> {
            limiter: &'a Mutex<TokenBucketLimiter>,
            reserved_ns: u128,
            reserved_tat_ns: u128,
            committed: bool,
        }

        impl Drop for ReservationGuard<'_> {
            fn drop(&mut self) {
                if !self.committed {
                    let mut limiter = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
                    limiter.release_reservation_at(
                        self.reserved_ns,
                        self.reserved_tat_ns,
                        Instant::now(),
                    );
                }
            }
        }

        let mut guard = ReservationGuard {
            limiter: &self.transfer_limiter,
            reserved_ns,
            reserved_tat_ns,
            committed: false,
        };

        self.transfer_throttled_count
            .fetch_add(1, Ordering::Relaxed);
        tokio::select! {
            biased;
            _ = wait_cancelled(cancel_rx) => {
                Err(FoundationError::Revoked("会话已撤销，中止文件传输限速等待".to_string()))
            }
            _ = tokio::time::sleep(wait) => {
                guard.committed = true;
                Ok(())
            }
        }
    }

    /// Recommended write slice size for `Transfer` frames so interactive streams can interleave.
    pub fn transfer_chunk_limit(&self) -> usize {
        (self.config.transfer_burst_bytes as usize)
            .min(TRANSFER_CHUNK_BYTES)
            .max(1024)
    }

    pub fn active_streams(&self) -> usize {
        self.counters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_total
    }

    pub fn active_streams_of(&self, kind: BusStreamKind) -> usize {
        self.counters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_by_kind[kind_index(kind)]
    }

    pub fn transfer_throttled_count(&self) -> u64 {
        self.transfer_throttled_count.load(Ordering::Relaxed)
    }

    pub fn rejected_concurrency_count(&self) -> u64 {
        self.rejected_concurrency_count.load(Ordering::Relaxed)
    }
}

/// Priority-ordered outbound frame queue ensuring `Control` (0) > `Events` (1) > `Terminal` (2)
/// > `Clipboard` (3) > `Forward` (4) > `Transfer` (5) with FIFO ordering within each priority tier.
#[derive(Debug, Default)]
pub struct PriorityFrameQueue {
    next_seq: u64,
    heap: BinaryHeap<PrioritizedFrame>,
}

#[derive(Debug)]
struct PrioritizedFrame {
    priority: u8,
    seq: u64,
    frame: BusFrame,
}

impl PartialEq for PrioritizedFrame {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority && self.seq == other.seq
    }
}

impl Eq for PrioritizedFrame {}

impl PartialOrd for PrioritizedFrame {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for PrioritizedFrame {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        // Lower numeric priority & lower sequence number come out of BinaryHeap first.
        other
            .priority
            .cmp(&self.priority)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl PriorityFrameQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, frame: BusFrame) {
        let priority = StreamScheduler::priority_of(frame.stream_kind());
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.heap.push(PrioritizedFrame {
            priority,
            seq,
            frame,
        });
    }

    pub fn pop(&mut self) -> Option<BusFrame> {
        self.heap.pop().map(|item| item.frame)
    }

    pub fn len(&self) -> usize {
        self.heap.len()
    }

    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }
}

async fn wait_cancelled(cancel_rx: &mut watch::Receiver<bool>) {
    if *cancel_rx.borrow() {
        return;
    }
    while cancel_rx.changed().await.is_ok() {
        if *cancel_rx.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use linkpulse_proto::ControlMessage;

    use super::*;

    #[test]
    fn frame_codec_roundtrips_fragmented_and_coalesced_chunks() {
        let f1 = BusFrame::Control(ControlMessage::Ping { sent_at_ms: 11 });
        let f2 = BusFrame::Control(ControlMessage::Pong {
            sent_at_ms: 11,
            host_at_ms: 22,
        });
        let b1 = encode_bus_frame(&f1).unwrap();
        let b2 = encode_bus_frame(&f2).unwrap();

        let mut combined = BytesMut::new();
        combined.extend_from_slice(&b1);
        combined.extend_from_slice(&b2);

        let mut dec = FrameDecoder::new();
        // Feed 3 bytes at a time to exercise partial header & payload reassembly.
        let mut decoded = Vec::new();
        for chunk in combined.chunks(3) {
            dec.push(chunk).unwrap();
            while let Some(frame) = dec.next_frame().unwrap() {
                decoded.push(frame);
            }
        }
        assert_eq!(decoded, vec![f1, f2]);
        assert!(dec.is_empty());
    }

    #[test]
    fn frame_decoder_rejects_zero_and_oversized_frames() {
        let mut dec = FrameDecoder::with_max_frame_bytes(64);
        dec.push(&0u32.to_be_bytes()).unwrap();
        assert!(matches!(dec.next_frame(), Err(FoundationError::Protocol(_))));

        let mut dec2 = FrameDecoder::with_max_frame_bytes(64);
        dec2.push(&128u32.to_be_bytes()).unwrap();
        assert!(matches!(
            dec2.next_frame(),
            Err(FoundationError::Protocol(_))
        ));
    }

    #[test]
    fn scheduler_reserves_interactive_slots_and_caps_transfer_concurrency() {
        let sched = StreamScheduler::new(StreamSchedulerConfig {
            max_concurrent_streams: 4,
            max_transfer_streams: 2,
            interactive_reserve_slots: 2,
            transfer_rate_bytes_per_sec: 1024,
            transfer_burst_bytes: 512,
        });

        // Bulk limit = 4 - 2 = 2.
        let p1 = sched.try_acquire_stream(BusStreamKind::Transfer).unwrap();
        let p2 = sched.try_acquire_stream(BusStreamKind::Transfer).unwrap();
        assert!(sched.try_acquire_stream(BusStreamKind::Transfer).is_err());
        assert!(sched.try_acquire_stream(BusStreamKind::Forward).is_err());

        // Interactive streams MUST still acquire reserved slots.
        let p3 = sched.try_acquire_stream(BusStreamKind::Control).unwrap();
        let p4 = sched.try_acquire_stream(BusStreamKind::Terminal).unwrap();
        assert_eq!(sched.active_streams(), 4);
        assert!(sched.try_acquire_stream(BusStreamKind::Events).is_err());

        drop(p1);
        drop(p2);
        assert_eq!(sched.active_streams(), 2);
        assert_eq!(sched.active_streams_of(BusStreamKind::Transfer), 0);
        drop(p3);
        drop(p4);
        assert_eq!(sched.active_streams(), 0);
    }

    #[test]
    fn priority_frame_queue_dispatches_interactive_before_bulk_fifo() {
        use linkpulse_proto::{
            BusEventMessage, ClipboardMessage, ForwardMessage, TerminalMessage, TransferMessage,
        };
        use uuid::Uuid;

        let mut q = PriorityFrameQueue::new();
        q.push(BusFrame::Transfer(TransferMessage::Cancel {
            transfer_id: Uuid::nil(),
            reason: None,
        }));
        q.push(BusFrame::Forward(ForwardMessage::ListRules));
        q.push(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 1,
            accepted: true,
            reason: None,
        }));
        q.push(BusFrame::Terminal(TerminalMessage::Close {
            terminal_id: Uuid::nil(),
        }));
        q.push(BusFrame::Events(BusEventMessage::Notice {
            level: "info".to_string(),
            message: "ev".to_string(),
        }));
        q.push(BusFrame::Control(ControlMessage::Ping { sent_at_ms: 1 }));
        q.push(BusFrame::Control(ControlMessage::Ping { sent_at_ms: 2 }));

        let kinds: Vec<BusStreamKind> = std::iter::from_fn(|| q.pop())
            .map(|f| f.stream_kind())
            .collect();
        assert_eq!(
            kinds,
            vec![
                BusStreamKind::Control,
                BusStreamKind::Control,
                BusStreamKind::Events,
                BusStreamKind::Terminal,
                BusStreamKind::Clipboard,
                BusStreamKind::Forward,
                BusStreamKind::Transfer,
            ]
        );
    }

    #[test]
    fn gcra_single_worker_enforces_exact_sustained_rate_without_2x_bypass() {
        let origin = Instant::now();
        let mut limiter = TokenBucketLimiter::new_at(1_000, 500, origin);

        // First burst (500 B) is immediate.
        let (w0, _, _) = limiter.try_acquire_at(500, origin);
        assert_eq!(w0, Duration::ZERO);

        // Next 4 chunks of 500 B each, advancing simulated clock by each returned wait.
        let mut t = origin;
        for step in 1..=4u64 {
            let (wait, _, _) = limiter.try_acquire_at(500, t);
            assert_eq!(
                wait,
                Duration::from_millis(500),
                "step {step} must wait full 500ms (no post-sleep double-count bypass)"
            );
            t += wait;
        }
        // Total sent: 5 * 500 = 2500 B at t = 2.0s == burst(500) + rate(1000) * 2.0s.
        assert_eq!(t.duration_since(origin), Duration::from_secs(2));

        // Idle period refills at most burst_bytes (500 B), never unbounded accumulation.
        let after_idle = t + Duration::from_secs(10);
        let (w_idle_1, _, _) = limiter.try_acquire_at(500, after_idle);
        assert_eq!(w_idle_1, Duration::ZERO);
        let (w_idle_2, _, _) = limiter.try_acquire_at(500, after_idle);
        assert_eq!(w_idle_2, Duration::from_millis(500));
    }

    #[test]
    fn gcra_oversize_chunk_waits_exact_deficit_and_tracks_debt() {
        let origin = Instant::now();
        let mut limiter = TokenBucketLimiter::new_at(1_000, 500, origin);

        // Request 2000 B (> 500 B burst): must wait 1500ms (deficit = 1500 B @ 1000 B/s).
        let (w1, _, _) = limiter.try_acquire_at(2_000, origin);
        assert_eq!(w1, Duration::from_millis(1_500));

        // Immediately after sending at t = 1500ms, another 500 B must still wait 500ms.
        let t1 = origin + w1;
        let (w2, _, _) = limiter.try_acquire_at(500, t1);
        assert_eq!(w2, Duration::from_millis(500));
    }

    #[tokio::test]
    async fn gcra_multi_worker_concurrency_respects_aggregate_rate() {
        // 10_000 B/s, burst 1_000 B. 4 workers x 2 chunks x 500 B = 4_000 B total.
        // Minimum elapsed time to transmit 4_000 B with 1_000 B burst is (4000 - 1000)/10000 = 300ms.
        let sched = Arc::new(StreamScheduler::new(StreamSchedulerConfig {
            max_concurrent_streams: 16,
            max_transfer_streams: 4,
            interactive_reserve_slots: 4,
            transfer_rate_bytes_per_sec: 10_000,
            transfer_burst_bytes: 1_000,
        }));
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let started = Instant::now();

        let mut handles = Vec::new();
        for _ in 0..4 {
            let s = Arc::clone(&sched);
            let mut rx = cancel_rx.clone();
            handles.push(tokio::spawn(async move {
                for _ in 0..2 {
                    s.acquire_transfer_bytes(500, &mut rx)
                        .await
                        .expect("acquire chunk");
                }
            }));
        }
        for h in handles {
            h.await.expect("worker join");
        }

        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(270),
            "aggregate multi-worker transfer bypassed GCRA rate limit: elapsed={elapsed:?}"
        );
        assert!(sched.transfer_throttled_count() >= 4);
    }

    #[tokio::test]
    async fn gcra_cancellation_aborts_immediately_and_refunds_unelapsed_budget() {
        let sched = Arc::new(StreamScheduler::new(StreamSchedulerConfig {
            max_concurrent_streams: 8,
            max_transfer_streams: 4,
            interactive_reserve_slots: 2,
            transfer_rate_bytes_per_sec: 1_000,
            transfer_burst_bytes: 500,
        }));
        let (cancel_tx, mut cancel_rx) = watch::channel(false);

        // Request an oversized 10_000 B chunk (9.5s wait) and cancel after 25ms.
        let s_clone = Arc::clone(&sched);
        let waiter = tokio::spawn(async move {
            s_clone.acquire_transfer_bytes(10_000, &mut cancel_rx).await
        });

        tokio::time::sleep(Duration::from_millis(25)).await;
        let _ = cancel_tx.send(true);
        let res = tokio::time::timeout(Duration::from_millis(500), waiter)
            .await
            .expect("cancelled waiter must abort promptly")
            .expect("join waiter");
        assert!(matches!(res, Err(FoundationError::Revoked(_))));

        // Because the cancelled 10_000 B reservation was refunded, a fresh worker requesting
        // 400 B (within the 500 B burst) must succeed immediately instead of waiting 9.5 seconds.
        let (_tx2, mut rx2) = watch::channel(false);
        let t0 = Instant::now();
        sched
            .acquire_transfer_bytes(400, &mut rx2)
            .await
            .expect("fresh transfer after cancel refund");
        assert!(
            t0.elapsed() < Duration::from_millis(250),
            "cancelled reservation leaked into GCRA debt: elapsed={:?}",
            t0.elapsed()
        );
    }
}
