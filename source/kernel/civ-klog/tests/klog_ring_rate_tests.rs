// CEP:FILE: source/kernel/civ-klog/tests/klog_ring_rate_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the kernel logging crate's stateful stores and their composition: ring eviction with the exact drop counter and FIFO drain, fail-closed ring transactionality, sequence monotonicity and the u64 overflow ceiling through the restoration constructor, rate-limit window expiry, tick-regression refusal, and table exhaustion, plus the composed rate-log-codec pipeline. The codec, assertion, crash-store, and enumeration scenarios live in tests/klog_tests.rs.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.1/17.2 make monotonic evidence order, bounded flooding, and transactional refusals the properties the logging port must be able to trust before the panic path depends on them. Split from the former single test binary to hold the ATOMIC-FILE line limit (standards 62.5) without dropping a scenario.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for leaked ring backings, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_ring_rate_tests output; Kani harnesses CS-b47 through CS-b51 in src/proofs/.
// CEP:SECURITY: Scenarios model adversarial callers: regressed ticks, saturated tables and rings, sequence ceilings, forged overflow pressure.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-klog KernelLog ring, RateLimiter, drop-record convention, composed pipeline
// CEP:TEST-QUOTA: 6 scenarios per binary; 10 across the crate's two test binaries; Kani bounded proofs per src/proofs/ (5 harnesses)
// CEP:TEST-DISTRIBUTION: 6 worst-case/adversarial (100%); happy paths are embedded in the drain and pipeline scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-klog --test klog_ring_rate_tests output

//! Adversarial ring, rate-limiter, and pipeline tests for the kernel
//! logging crate.

use civ_klog::error::KlogError;
use civ_klog::log::{KernelLog, OverflowPolicy, FIRST_SEQUENCE};
use civ_klog::rate::{
    drop_record_fields, RateLimiter, RateVerdict, RATE_LIMIT_PER_WINDOW, RATE_TABLE_SLOTS,
    RATE_WINDOW_TICKS,
};
use civ_klog::record::{
    LogFacility, LogLevel, LogRecord, MSG_BOOT_COMPLETE, MSG_BOOT_START, MSG_EXCEPTION_UNHANDLED,
    MSG_INTERRUPT_STORM, MSG_MEMORY_EXHAUSTED, MSG_PANIC_RECORDED, MSG_RATE_LIMIT_DROP,
    MSG_RING_EVICT, MSG_RNG_ENTROPY_LOW, MSG_SCHED_STARVATION,
};

/// Ring capacity for the eviction and FIFO scenarios.
const RING_CAP_SMALL: usize = 3;
/// Ring capacity for the fail-closed scenario.
const RING_CAP_TINY: usize = 2;
/// Number of records logged past the small capacity (evictions: 2).
const LOG_PAST_SMALL: usize = 5;
/// Expected evictions when LOG_PAST_SMALL logs hit RING_CAP_SMALL slots.
const EXPECTED_EVICTED: u64 = 2;
/// First sequence not used by the tiny fail-closed ring scenario.
const SEQ_NEXT_AFTER_TINY: u64 = 2;
/// Distinct test sequence / token values.
const TOKEN_A: u64 = 0x0BAD_F00D_0000_0001;
/// Distinct test token.
const TOKEN_B: u64 = 0x0BAD_F00D_0000_0002;
/// Distinct test token.
const TOKEN_C: u64 = 0x0BAD_F00D_0000_0003;
/// Distinct test arg (within the detail-token mask, so round trips are exact).
const ARG_TOKEN: u64 = 0x0000_F00D_CAFE_0042;
/// Message id for the pipeline scenario.
const PIPELINE_ID: u16 = MSG_MEMORY_EXHAUSTED;
/// Base message id for the key-table exhaustion sweep.
const TABLE_KEY_BASE: u16 = MSG_BOOT_START;
/// Window tick used by the rate scenarios.
const WINDOW_TICK_BASE: u64 = 100;
/// One tick before WINDOW_TICK_BASE (the regression probe).
const WINDOW_TICK_BEFORE: u64 = 99;
/// Window tick one full window later (expiry probe).
const WINDOW_TICK_NEXT: u64 = WINDOW_TICK_BASE + RATE_WINDOW_TICKS;
/// Additional permits the first tracked key receives before its window
/// reaches the limit (its initial allow already consumed one).
const ADDITIONAL_ALLOWS_TO_LIMIT: u16 = RATE_LIMIT_PER_WINDOW - 2;
/// Expected drop count after one extra over-limit permit.
const ONE_DROP: u64 = 1;

/// Builds a leaked ring backing of the given capacity.
// CEP:WHAT: Leaks a fresh LogRecord backing for one test ring.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned ring memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only allocation, none in the code under test.
// CEP:COST: O(capacity) construction; test-side only.
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_ring_rate_tests suite build.
fn leaked_backing(capacity: usize) -> &'static mut [LogRecord] {
    let backing: &'static mut [LogRecord] =
        Box::leak(vec![LogRecord::EMPTY; capacity].into_boxed_slice());
    backing
}

/// Builds a fresh ring over a leaked backing.
// CEP:WHAT: Builds a fresh KernelLog over leaked test memory with the given policy.
// CEP:WHY: One construction path for the ring scenarios; the expect message names the only structural requirement (a nonempty backing).
// CEP:STATUS: complete
// CEP:FAILURE: A failing expectation aborts the test run (the caller misconfigured the fixture, not the code under test).
// CEP:ASSUMES: Host test target.
// CEP:COST: O(capacity) clearing pass; test-side only.
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_ring_rate_tests suite build.
fn build_ring(capacity: usize, policy: OverflowPolicy) -> KernelLog<'static> {
    let backing = leaked_backing(capacity);
    KernelLog::new_with_sequence(backing, policy, FIRST_SEQUENCE)
        .expect("test configuration must be structurally valid")
}

/// Builds a fresh ring restored at a caller-chosen next sequence (the
/// ceiling-entry path).
// CEP:WHAT: Builds a fresh KernelLog restored at the given next sequence over leaked test memory.
// CEP:WHY: The u64 sequence ceiling is only reachable in test budgets through the restoration constructor, the same rationale as the civ-sync lock-debugging constructors.
// CEP:STATUS: complete
// CEP:FAILURE: A failing expectation aborts the test run (fixture misconfiguration, not the code under test).
// CEP:ASSUMES: Host test target.
// CEP:COST: O(capacity) clearing pass; test-side only.
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_ring_rate_tests test_sequence_monotonic_and_overflow_refusal.
fn build_ceiling_ring(next_sequence: u64) -> KernelLog<'static> {
    let backing = leaked_backing(RING_CAP_SMALL);
    KernelLog::new_with_sequence(backing, OverflowPolicy::EvictOldest, next_sequence)
        .expect("test configuration must be structurally valid")
}

#[test]
// CEP:ID: CS-c103
// CEP:WHAT: Drives the evict-oldest policy: five logs into a three-slot ring evict exactly the two oldest records (drop counter exact, saturating semantics stated), the drain returns the surviving three in FIFO order with their payloads verbatim, the drained ring accepts new records with unbroken sequences, the drain() iterator yields the same FIFO order over a full ring (three records, then exact emptiness), and the KernelLog::new convenience constructor validates its backing and defaults to the evict-oldest policy (eviction counted).
// CEP:WHY: The newest-evidence-wins decision is the documented policy for post-mortem value; the exact eviction count and unbroken sequence continuity are what make the loss honest (design.md 17.2 recovery components), and the convenience constructor plus the drain iterator are public API that must not ship unexercised.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_ring_rate_tests test_ring_eviction_fifo_and_drop_counter; Kani harness CS-b48 for bounded symbolic sequences.
fn test_ring_eviction_fifo_and_drop_counter() {
    let mut empty_backing = [LogRecord::EMPTY; 0];
    assert_eq!(
        KernelLog::new(&mut empty_backing).unwrap_err(),
        KlogError::InvalidArgument
    );
    let mut fresh_backing = [LogRecord::EMPTY; RING_CAP_TINY];
    let mut fresh = KernelLog::new(&mut fresh_backing).expect("a nonempty backing is valid");
    assert_eq!(fresh.len(), 0);
    assert_eq!(fresh.capacity(), RING_CAP_TINY);
    let mut fresh_logs = 0;
    while fresh_logs < RING_CAP_TINY + 1 {
        assert_eq!(
            fresh.log(
                LogLevel::Info,
                LogFacility::Kernel,
                MSG_BOOT_START,
                TOKEN_A,
                TOKEN_B,
                TOKEN_C
            ),
            Ok(fresh_logs as u64),
            "the convenience constructor starts at the first sequence"
        );
        fresh_logs += 1;
    }
    assert_eq!(
        fresh.dropped_count(),
        ONE_DROP,
        "the default policy is EvictOldest: one eviction at capacity"
    );

    let mut ring = build_ring(RING_CAP_SMALL, OverflowPolicy::EvictOldest);
    let mut logged = 0;
    while logged < LOG_PAST_SMALL {
        let outcome = ring.log(
            LogLevel::Error,
            LogFacility::Mem,
            MSG_MEMORY_EXHAUSTED,
            TOKEN_A + logged as u64,
            ARG_TOKEN,
            TOKEN_B + logged as u64,
        );
        assert_eq!(
            outcome,
            Ok(logged as u64),
            "sequences must be 0..n in order"
        );
        logged += 1;
    }
    assert_eq!(ring.len(), RING_CAP_SMALL);
    assert_eq!(ring.capacity(), RING_CAP_SMALL);
    assert_eq!(ring.dropped_count(), EXPECTED_EVICTED);

    let mut drained = 0;
    while drained < RING_CAP_SMALL {
        let record = ring.pop_oldest().expect("the ring must still hold records");
        let expected_sequence = (LOG_PAST_SMALL - RING_CAP_SMALL + drained) as u64;
        assert_eq!(record.sequence, expected_sequence, "FIFO drain order");
        assert_eq!(record.message_id, MSG_MEMORY_EXHAUSTED);
        assert_eq!(record.arg0, TOKEN_A + expected_sequence, "payload verbatim");
        assert_eq!(record.timestamp_token, TOKEN_B + expected_sequence);
        drained += 1;
    }
    assert!(ring.pop_oldest().is_none());
    assert_eq!(ring.dropped_count(), EXPECTED_EVICTED);

    let resumed = ring.log(
        LogLevel::Warn,
        LogFacility::Kernel,
        MSG_RING_EVICT,
        ring.dropped_count(),
        TOKEN_A,
        TOKEN_C,
    );
    assert_eq!(
        resumed,
        Ok(LOG_PAST_SMALL as u64),
        "sequences stay unbroken"
    );

    let mut extra = 0;
    while extra < RING_CAP_SMALL - 1 {
        assert_eq!(
            ring.log(
                LogLevel::Info,
                LogFacility::Kernel,
                MSG_BOOT_START,
                TOKEN_A,
                TOKEN_B,
                TOKEN_C
            ),
            Ok((LOG_PAST_SMALL + extra + 1) as u64),
            "the drain-iterator scenario stays sequence-continuous"
        );
        extra += 1;
    }
    let mut drained_iter = 0;
    for record in ring.drain() {
        let expected = (LOG_PAST_SMALL + drained_iter) as u64;
        assert_eq!(record.sequence, expected, "the drain iterator is FIFO");
        assert_eq!(record.timestamp_token, TOKEN_C, "payload verbatim");
        drained_iter += 1;
    }
    assert_eq!(
        drained_iter, RING_CAP_SMALL,
        "the iterator drained the ring"
    );
    assert!(ring.is_empty());
    assert!(ring.pop_oldest().is_none(), "the drained ring stays empty");
}

#[test]
// CEP:ID: CS-c104
// CEP:WHAT: Pins the fail-closed policy end to end: two logs fill the tiny ring, the third refuses with RingFull while the state witness (head, len, next_sequence, dropped) stays byte-identical (no sequence burned by a refusal), the drained contents are intact, and after one pop the next log succeeds with exactly the unburned sequence.
// CEP:WHY: Fail-closed refusal that silently burned a sequence number would renumber evidence (a later record would appear earlier than its true order); the transactionality witness is the property that keeps refusal safe (standards Law 6).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_ring_rate_tests test_ring_fail_closed_transactional; the fail-closed arm of Kani harness CS-b48.
fn test_ring_fail_closed_transactional() {
    let mut ring = build_ring(RING_CAP_TINY, OverflowPolicy::FailClosed);
    assert_eq!(
        ring.log(
            LogLevel::Info,
            LogFacility::Kernel,
            MSG_BOOT_START,
            TOKEN_A,
            TOKEN_B,
            TOKEN_C
        ),
        Ok(FIRST_SEQUENCE)
    );
    assert_eq!(
        ring.log(
            LogLevel::Info,
            LogFacility::Kernel,
            MSG_BOOT_COMPLETE,
            TOKEN_B,
            TOKEN_A,
            TOKEN_C
        ),
        Ok(FIRST_SEQUENCE + 1)
    );
    let before = ring.state();
    assert_eq!(
        ring.log(
            LogLevel::Error,
            LogFacility::Exn,
            MSG_EXCEPTION_UNHANDLED,
            TOKEN_C,
            TOKEN_C,
            TOKEN_C
        ),
        Err(KlogError::RingFull)
    );
    assert_eq!(ring.state(), before, "refusal must burn no state");
    assert_eq!(ring.dropped_count(), 0, "fail-closed never evicts");

    let first = ring.pop_oldest().expect("the ring contents are intact");
    assert_eq!(first.sequence, FIRST_SEQUENCE);
    assert_eq!(first.message_id, MSG_BOOT_START);
    assert_eq!(
        ring.log(
            LogLevel::Error,
            LogFacility::Exn,
            MSG_EXCEPTION_UNHANDLED,
            TOKEN_C,
            TOKEN_C,
            TOKEN_C
        ),
        Ok(SEQ_NEXT_AFTER_TINY),
        "the unburned sequence lands on the next successful log"
    );
}

#[test]
// CEP:ID: CS-c105
// CEP:WHAT: Pins sequence monotonicity and the ceiling: fresh sequences are strictly increasing, the empty backing is rejected, a restored sequence at u64::MAX refuses every log with SequenceOverflow and changes nothing, and a restored u64::MAX - 1 accepts exactly one log (the value u64::MAX itself is never assigned).
// CEP:WHY: A wrapped or silently skipped sequence would forge evidence order; the restoration constructor makes the ceiling reachable and the refusal observable without 2^64 calls (the same rationale as the civ-sync sequence witnesses).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the ceiling is entered through new_with_sequence (the restoration path).
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_ring_rate_tests test_sequence_monotonic_and_overflow_refusal; the sequence arm of Kani harness CS-b48 (monotonicity within the bound).
fn test_sequence_monotonic_and_overflow_refusal() {
    let mut empty = [LogRecord::EMPTY; 0];
    assert_eq!(
        KernelLog::new_with_sequence(&mut empty, OverflowPolicy::EvictOldest, FIRST_SEQUENCE)
            .unwrap_err(),
        KlogError::InvalidArgument
    );

    let mut ring = build_ring(RING_CAP_SMALL, OverflowPolicy::EvictOldest);
    let mut previous = None;
    let mut issued = 0;
    while issued < LOG_PAST_SMALL {
        let sequence = ring
            .log(
                LogLevel::Debug,
                LogFacility::Sched,
                MSG_SCHED_STARVATION,
                TOKEN_A,
                TOKEN_B,
                TOKEN_C,
            )
            .expect("eviction policy never refuses capacity");
        if let Some(prior) = previous {
            assert!(sequence > prior, "sequences must strictly increase");
        }
        previous = Some(sequence);
        issued += 1;
    }

    let mut ceiling = build_ceiling_ring(u64::MAX);
    let before = ceiling.state();
    assert_eq!(
        ceiling.log(
            LogLevel::Error,
            LogFacility::Kernel,
            MSG_PANIC_RECORDED,
            TOKEN_A,
            TOKEN_B,
            TOKEN_C
        ),
        Err(KlogError::SequenceOverflow)
    );
    assert_eq!(ceiling.state(), before, "the ceiling must change nothing");
    assert_eq!(ceiling.pop_oldest(), None);

    let mut last = build_ceiling_ring(u64::MAX - 1);
    assert_eq!(
        last.log(
            LogLevel::Error,
            LogFacility::Kernel,
            MSG_PANIC_RECORDED,
            TOKEN_A,
            TOKEN_B,
            TOKEN_C
        ),
        Ok(u64::MAX - 1),
        "u64::MAX - 1 is assignable"
    );
    assert_eq!(
        last.log(
            LogLevel::Error,
            LogFacility::Kernel,
            MSG_PANIC_RECORDED,
            TOKEN_A,
            TOKEN_B,
            TOKEN_C
        ),
        Err(KlogError::SequenceOverflow),
        "u64::MAX itself is never assigned"
    );
}

#[test]
// CEP:ID: CS-c106
// CEP:WHAT: Pins the rate window semantics: exactly RATE_LIMIT_PER_WINDOW allows inside one window, the next permit drops with the drop counter incrementing per drop, a tick a full window later opens a new window (allow again), a regressed tick refuses with TickRegression, and the regression refusal is transactional (the drop point lands exactly where it did before the refusal).
// CEP:WHY: The limiter's verdict must be exact at the boundary: one allow too many defeats the flooding bound, one too few loses evidence; the transactional regression refusal keeps a lying tick from re-opening windows (design.md 3.1 logging under load).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; ticks are caller-supplied (the crate holds no time source).
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_ring_rate_tests test_rate_limit_window_and_regression; Kani harness CS-b49 (drop only at the limit, transactional).
fn test_rate_limit_window_and_regression() {
    let mut limiter = RateLimiter::new();
    let mut allowed = 0;
    while allowed < RATE_LIMIT_PER_WINDOW {
        assert_eq!(
            limiter.permit(LogFacility::Kernel, MSG_RATE_LIMIT_DROP, WINDOW_TICK_BASE),
            Ok(RateVerdict::Allow)
        );
        allowed += 1;
    }
    assert_eq!(
        limiter.permit(LogFacility::Kernel, MSG_RATE_LIMIT_DROP, WINDOW_TICK_BASE),
        Ok(RateVerdict::DropByRateLimit)
    );
    assert_eq!(limiter.dropped_count(), ONE_DROP);
    assert_eq!(
        limiter.permit(LogFacility::Kernel, MSG_RATE_LIMIT_DROP, WINDOW_TICK_BASE),
        Ok(RateVerdict::DropByRateLimit)
    );
    assert_eq!(limiter.dropped_count(), ONE_DROP + 1);
    assert_eq!(
        limiter.permit(LogFacility::Kernel, MSG_RATE_LIMIT_DROP, WINDOW_TICK_NEXT),
        Ok(RateVerdict::Allow),
        "a full window later the window is new"
    );
    assert_eq!(limiter.dropped_count(), ONE_DROP + 1);
    assert_eq!(
        limiter.permit(LogFacility::Kernel, MSG_RATE_LIMIT_DROP, WINDOW_TICK_BASE),
        Err(KlogError::TickRegression),
        "a tick below the tracked window start fails closed"
    );
    assert_eq!(limiter.dropped_count(), ONE_DROP + 1, "errors drop nothing");

    let mut transactional = RateLimiter::new();
    let mut staged = 0;
    while staged < RATE_LIMIT_PER_WINDOW - 1 {
        assert_eq!(
            transactional.permit(LogFacility::Intr, MSG_INTERRUPT_STORM, WINDOW_TICK_BASE),
            Ok(RateVerdict::Allow)
        );
        staged += 1;
    }
    assert_eq!(
        transactional.permit(LogFacility::Intr, MSG_INTERRUPT_STORM, WINDOW_TICK_BEFORE),
        Err(KlogError::TickRegression)
    );
    assert_eq!(
        transactional.permit(LogFacility::Intr, MSG_INTERRUPT_STORM, WINDOW_TICK_BASE),
        Ok(RateVerdict::Allow),
        "the refusal burned no accounting: the limit allows exactly one more"
    );
    assert_eq!(
        transactional.permit(LogFacility::Intr, MSG_INTERRUPT_STORM, WINDOW_TICK_BASE),
        Ok(RateVerdict::DropByRateLimit),
        "the drop point is exactly the limit after the refusal"
    );
}

#[test]
// CEP:ID: CS-c107
// CEP:WHAT: Pins rate-table exhaustion: RATE_TABLE_SLOTS distinct keys track and allow, the next new key refuses with RateTableFull while the table (occupancy and drop counter) is unchanged, and the tracked keys keep their exact window accounting after the refusal.
// CEP:WHY: The fixed table is the limiter's own bound; a silent admission on exhaustion would unbound the state and a silent drop would lose evidence invisibly - the typed error is the only honest behavior (standards Law 6).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; distinct keys are distinct (facility, message_id) pairs.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_ring_rate_tests test_rate_table_full_fail_closed.
fn test_rate_table_full_fail_closed() {
    let mut limiter = RateLimiter::new();
    let mut key = TABLE_KEY_BASE;
    while key < TABLE_KEY_BASE + RATE_TABLE_SLOTS as u16 {
        assert_eq!(
            limiter.permit(LogFacility::Kernel, key, WINDOW_TICK_BASE),
            Ok(RateVerdict::Allow),
            "each new key must track and allow"
        );
        key += 1;
    }
    assert_eq!(limiter.active_slots(), RATE_TABLE_SLOTS);
    assert_eq!(limiter.dropped_count(), 0);

    assert_eq!(
        limiter.permit(LogFacility::Rng, MSG_RNG_ENTROPY_LOW, WINDOW_TICK_BASE),
        Err(KlogError::RateTableFull)
    );
    assert_eq!(limiter.active_slots(), RATE_TABLE_SLOTS, "no state change");
    assert_eq!(limiter.dropped_count(), 0, "no drop on a refused key");

    assert_eq!(
        limiter.permit(LogFacility::Kernel, TABLE_KEY_BASE, WINDOW_TICK_BASE),
        Ok(RateVerdict::Allow),
        "tracked keys keep their accounting after the refusal"
    );
    let mut fills = 0;
    while fills < ADDITIONAL_ALLOWS_TO_LIMIT {
        assert_eq!(
            limiter.permit(LogFacility::Kernel, TABLE_KEY_BASE, WINDOW_TICK_BASE),
            Ok(RateVerdict::Allow)
        );
        fills += 1;
    }
    assert_eq!(
        limiter.permit(LogFacility::Kernel, TABLE_KEY_BASE, WINDOW_TICK_BASE),
        Ok(RateVerdict::DropByRateLimit),
        "the first tracked key is exactly at its limit"
    );
}

#[test]
// CEP:ID: CS-c111
// CEP:WHAT: Runs the composed pipeline: a rate-limited log permit (Allow) flows into the ring with the drop-record convention (level Warn, MSG_RATE_LIMIT_DROP, arg0 the drop total, arg1 the window tick), the stored record encodes and decodes back to the identical value, a dropped verdict logs the drop record instead of the message, and a fail-closed refusal leaves the ring untouched.
// CEP:WHY: The port composes exactly these three components; the pipeline test pins their shared conventions (message ids, argument semantics, codec frame) so the composition cannot drift from the parts (standards Law 8).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the drop record is built from drop_record_fields (the canonical convention).
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_ring_rate_tests test_pipeline_rate_log_codec.
fn test_pipeline_rate_log_codec() {
    let mut limiter = RateLimiter::new();
    let mut ring = build_ring(RING_CAP_SMALL, OverflowPolicy::FailClosed);
    let (level, message_id, arg0, arg1) =
        drop_record_fields(limiter.dropped_count(), WINDOW_TICK_BASE);
    assert_eq!(level, LogLevel::Warn);
    assert_eq!(message_id, MSG_RATE_LIMIT_DROP);

    let verdict = limiter.permit(LogFacility::Kernel, PIPELINE_ID, WINDOW_TICK_BASE);
    assert_eq!(verdict, Ok(RateVerdict::Allow));
    assert_eq!(
        ring.log(
            level,
            LogFacility::Kernel,
            message_id,
            arg0,
            arg1,
            WINDOW_TICK_BASE
        ),
        Ok(FIRST_SEQUENCE)
    );
    let stored = ring.pop_oldest().expect("the pipeline stored one record");
    assert_eq!(
        civ_klog::codec::decode(&civ_klog::codec::encode(&stored)).as_ref(),
        Ok(&stored),
        "the pipeline record round-trips"
    );
    assert_eq!(stored.message_id, MSG_RATE_LIMIT_DROP);
    assert_eq!(stored.arg1, WINDOW_TICK_BASE);

    let mut floods = 0;
    while floods < RATE_LIMIT_PER_WINDOW - 1 {
        assert_eq!(
            limiter.permit(LogFacility::Kernel, PIPELINE_ID, WINDOW_TICK_BASE),
            Ok(RateVerdict::Allow)
        );
        floods += 1;
    }
    assert_eq!(
        limiter.permit(LogFacility::Kernel, PIPELINE_ID, WINDOW_TICK_BASE),
        Ok(RateVerdict::DropByRateLimit)
    );
    let (drop_level, drop_id, drop_arg0, drop_arg1) =
        drop_record_fields(limiter.dropped_count(), WINDOW_TICK_BASE);
    assert_eq!(drop_arg0, ONE_DROP, "arg0 is the drop total by convention");
    assert_eq!(
        ring.log(
            drop_level,
            LogFacility::Kernel,
            drop_id,
            drop_arg0,
            drop_arg1,
            WINDOW_TICK_BASE
        ),
        Ok(FIRST_SEQUENCE + 1),
        "the drop record itself is logged, not the dropped message"
    );

    let mut saturated = build_ring(RING_CAP_TINY, OverflowPolicy::FailClosed);
    let mut preload = 0;
    while preload < RING_CAP_TINY {
        assert_eq!(
            saturated.log(
                LogLevel::Info,
                LogFacility::Kernel,
                MSG_BOOT_START,
                TOKEN_A,
                TOKEN_B,
                TOKEN_C
            ),
            Ok(preload as u64)
        );
        preload += 1;
    }
    let before = saturated.state();
    assert_eq!(
        saturated.log(
            LogLevel::Error,
            LogFacility::Mem,
            MSG_MEMORY_EXHAUSTED,
            TOKEN_A,
            TOKEN_B,
            TOKEN_C
        ),
        Err(KlogError::RingFull)
    );
    assert_eq!(saturated.state(), before);
    assert_eq!(saturated.len(), RING_CAP_TINY, "nothing entered the ring");
}
