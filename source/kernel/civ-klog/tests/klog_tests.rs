// CEP:FILE: source/kernel/civ-klog/tests/klog_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the kernel logging crate's model surfaces: codec round-trip and fail-closed decoding with the pinned error taxonomy and display strings, assertion decision totality and the detail-token truncation boundary, crash-store FIFO and fail-closed refusal, and discriminant totality over the full u8 range. The stateful ring, rate-limiter, and pipeline scenarios live in tests/klog_ring_rate_tests.rs.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.1/17.2 make fail-closed untrusted decoding, deterministic assertion evidence, and bounded panic-evidence stores the properties the logging port must be able to trust before the panic path depends on them. Split from the former single test binary to hold the ATOMIC-FILE line limit (standards 62.5) without dropping a scenario.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; no test-side allocation is needed for these scenarios (all state is stack or owned by the structures under test).
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_tests output; Kani harnesses CS-b47 through CS-b51 in src/proofs/.
// CEP:SECURITY: Scenarios model adversarial callers: forged frames, wrapped byte codes, saturated stores, sequence-independent evidence packing.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-klog codec, assertion decision, CrashRecorder, closed enumerations
// CEP:TEST-QUOTA: 4 scenarios per binary; 10 across the crate's two test binaries; Kani bounded proofs per src/proofs/ (5 harnesses)
// CEP:TEST-DISTRIBUTION: 4 worst-case/adversarial (100%); happy paths are embedded in the round-trip and FIFO scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-klog --test klog_tests output

//! Adversarial tests for the kernel logging crate's model surfaces.

use civ_klog::assert::{check, AssertionFailure, AssertionOutcome, ARG_MASK};
use civ_klog::codec::{decode, encode, RECORD_BYTES};
use civ_klog::crash::{CrashRecorder, PanicReason, PanicRecord, CRASH_CAPACITY};
use civ_klog::error::KlogError;
use civ_klog::record::{
    LogFacility, LogLevel, LogRecord, MSG_ASSERTION_FAILED, MSG_BOOT_COMPLETE, MSG_BOOT_START,
    MSG_CORE_LIMIT, MSG_EXCEPTION_UNHANDLED, MSG_HEAP_SLAB_EXHAUSTED, MSG_INTERRUPT_STORM,
    MSG_MEMORY_EXHAUSTED, MSG_PANIC_RECORDED, MSG_PROC_EXIT, MSG_RATE_LIMIT_DROP,
    MSG_RESERVED_ZERO, MSG_RING_EVICT, MSG_RNG_ENTROPY_LOW, MSG_SCHED_STARVATION,
    MSG_SYNC_SEQUENCE_OVERFLOW, MSG_TICK_DRIFT, MSG_VMM_MAP_CONFLICT,
};

/// Distinct test sequence / token values.
const TOKEN_A: u64 = 0x0BAD_F00D_0000_0001;
/// Distinct test token.
const TOKEN_B: u64 = 0x0BAD_F00D_0000_0002;
/// Distinct test token.
const TOKEN_C: u64 = 0x0BAD_F00D_0000_0003;
/// Distinct test arg (within the detail-token mask, so round trips are exact).
const ARG_TOKEN: u64 = 0x0000_F00D_CAFE_0042;
/// Expected drop count after one extra over-limit permit.
const ONE_DROP: u64 = 1;
/// An invalid level code (the valid set is 0..=3).
const BAD_LEVEL_CODE: u8 = 4;
/// An invalid facility code (the valid set is 0..=10).
const BAD_FACILITY_CODE: u8 = 11;
/// Frame length one byte short of RECORD_BYTES.
const SHORT_FRAME: usize = RECORD_BYTES - 1;
/// Frame length one byte long.
const LONG_FRAME: usize = RECORD_BYTES + 1;
/// Argument above the detail-token mask (its high bit is the truncation case).
const WIDE_ARG: u64 = ARG_MASK + 1;
/// Detail token for (MSG_ASSERTION_FAILED, ARG_TOKEN).
const TOKEN_FOR_ASSERT: u64 = (MSG_ASSERTION_FAILED as u64) << 48 | (ARG_TOKEN & ARG_MASK);
/// Crash detail tokens for the FIFO scenario.
const CRASH_TOKEN_A: u64 = TOKEN_A;
/// Crash detail token.
const CRASH_TOKEN_B: u64 = TOKEN_B;
/// Crash detail token.
const CRASH_TOKEN_C: u64 = TOKEN_C;
/// Records stored in the crash FIFO scenario before the capacity probe.
const CRASH_PRELOADED: usize = 3;
/// Expected refusals after two over-capacity crash records.
const EXPECTED_REFUSED: u64 = 2;
/// Exclusive bound of the u8 code sweep.
const CODE_SWEEP_LIMIT: u16 = u8::MAX as u16 + 1;

#[test]
// CEP:ID: CS-c102
// CEP:WHAT: Pins the codec round trip (a fully populated record encodes and decodes back to the identical value, including the little-endian message id), the fail-closed matrix (bad level, bad facility, nonzero reserved, three wrong lengths), the documented validation precedence (reserved beats discriminants), and every KlogError display string.
// CEP:WHY: The decode boundary is the untrusted-input surface (threat model TM-2); exact classification and fixed diagnostics strings are what the port's error reporting and the crash-dump reader's frame parser depend on (standards Law 8: no stale documentation of the wire contract).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the frame under test is built by encode (the trusted direction) and corrupted one field at a time.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_tests test_codec_round_trip_fail_closed; Kani harness CS-b47 for the full symbolic byte space.
fn test_codec_round_trip_fail_closed() {
    let record = LogRecord {
        level: LogLevel::Warn,
        facility: LogFacility::Intr,
        sequence: TOKEN_A,
        timestamp_token: TOKEN_B,
        message_id: MSG_INTERRUPT_STORM,
        arg0: TOKEN_C,
        arg1: ARG_TOKEN,
    };
    let frame = encode(&record);
    assert_eq!(frame.len(), RECORD_BYTES);
    assert_eq!(decode(&frame).as_ref(), Ok(&record));

    let mut forged = frame;
    forged[civ_klog::codec::OFF_LEVEL] = BAD_LEVEL_CODE;
    assert_eq!(decode(&forged).unwrap_err(), KlogError::InvalidLevel);
    let mut forged_facility = frame;
    forged_facility[civ_klog::codec::OFF_FACILITY] = BAD_FACILITY_CODE;
    assert_eq!(
        decode(&forged_facility).unwrap_err(),
        KlogError::InvalidFacility
    );
    let mut forged_reserved = frame;
    forged_reserved[civ_klog::codec::OFF_RESERVED] = u8::MAX;
    assert_eq!(
        decode(&forged_reserved).unwrap_err(),
        KlogError::ReservedNonZero
    );
    let mut forged_both = frame;
    forged_both[civ_klog::codec::OFF_RESERVED] = u8::MAX;
    forged_both[civ_klog::codec::OFF_LEVEL] = BAD_LEVEL_CODE;
    assert_eq!(
        decode(&forged_both).unwrap_err(),
        KlogError::ReservedNonZero,
        "reserved bytes are validated before the discriminants"
    );

    let short = [0u8; SHORT_FRAME];
    let long_frame = [0u8; LONG_FRAME];
    let empty_frame = [0u8; 0];
    assert_eq!(decode(&short).unwrap_err(), KlogError::InvalidBuffer);
    assert_eq!(
        decode(&long_frame[..]).unwrap_err(),
        KlogError::InvalidBuffer
    );
    assert_eq!(
        decode(&empty_frame[..]).unwrap_err(),
        KlogError::InvalidBuffer
    );

    assert_eq!(
        KlogError::InvalidArgument.to_string(),
        "invalid backing store for kernel log"
    );
    assert_eq!(
        KlogError::InvalidBuffer.to_string(),
        "codec buffer length is not the record size"
    );
    assert_eq!(
        KlogError::InvalidLevel.to_string(),
        "encoded level byte is not a known discriminant"
    );
    assert_eq!(
        KlogError::InvalidFacility.to_string(),
        "encoded facility byte is not a known discriminant"
    );
    assert_eq!(
        KlogError::ReservedNonZero.to_string(),
        "reserved codec byte is nonzero"
    );
    assert_eq!(
        KlogError::SequenceOverflow.to_string(),
        "log sequence counter is at the u64 ceiling"
    );
    assert_eq!(
        KlogError::RingFull.to_string(),
        "kernel log ring is at capacity under fail-closed policy"
    );
    assert_eq!(
        KlogError::RateTableFull.to_string(),
        "rate limiter key table has no free slot"
    );
    assert_eq!(
        KlogError::TickRegression.to_string(),
        "window tick moved backwards for a tracked key"
    );
    assert_eq!(
        KlogError::CrashStoreFull.to_string(),
        "crash recorder store is at capacity"
    );
}

#[test]
// CEP:ID: CS-c108
// CEP:WHAT: Pins the assertion decision: true yields Held with the pair verbatim, false yields Failed with AssertionFailed and both fields verbatim, the held/failure accessors are disjoint, the detail token round-trips exactly below the mask, the documented truncation above the mask is exact (masked argument, preserved id), and distinct ids cannot alias in the token.
// CEP:WHY: The decision is the trust boundary between a kernel assertion and the crash recorder; determinism and a reversible, injective token are what the dump reader's evidence depends on (design.md 3.1 assertions, 17.2 crash recorder).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the truncation convention is the documented one (ARG_MASK).
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_tests test_assertion_decision_totality_and_token; Kani harness CS-b50 (full symbolic input space).
fn test_assertion_decision_totality_and_token() {
    let held = check(true, MSG_ASSERTION_FAILED, ARG_TOKEN);
    assert!(held.is_held());
    assert_eq!(held.held_pair(), Some((MSG_ASSERTION_FAILED, ARG_TOKEN)));
    assert_eq!(held.failure(), None);
    assert_ne!(
        held,
        AssertionOutcome::Failed(AssertionFailure {
            reason: PanicReason::AssertionFailed,
            message_id: MSG_ASSERTION_FAILED,
            arg: ARG_TOKEN,
        }),
        "the decision must mirror the condition"
    );

    let failed = check(false, MSG_ASSERTION_FAILED, ARG_TOKEN);
    assert!(!failed.is_held());
    assert_eq!(failed.held_pair(), None);
    let evidence = failed.failure().expect("a failed check carries evidence");
    assert_eq!(evidence.reason, PanicReason::AssertionFailed);
    assert_eq!(evidence.message_id, MSG_ASSERTION_FAILED);
    assert_eq!(evidence.arg, ARG_TOKEN);
    assert_eq!(evidence.detail_token(), TOKEN_FOR_ASSERT);

    let restored = AssertionFailure::from_detail_token(TOKEN_FOR_ASSERT);
    assert_eq!(restored, evidence, "the token round-trips exactly");

    let wide = check(false, MSG_ASSERTION_FAILED, WIDE_ARG);
    let wide_token = wide
        .failure()
        .expect("wide argument still carries evidence")
        .detail_token();
    let wide_restored = AssertionFailure::from_detail_token(wide_token);
    assert_eq!(wide_restored.message_id, MSG_ASSERTION_FAILED);
    assert_eq!(
        wide_restored.arg,
        WIDE_ARG & ARG_MASK,
        "documented truncation"
    );
    assert_eq!(wide_restored.arg, 0);

    let other = AssertionFailure {
        reason: PanicReason::AssertionFailed,
        message_id: MSG_PROC_EXIT,
        arg: ARG_TOKEN & ARG_MASK,
    };
    assert_ne!(other.detail_token(), evidence.detail_token());
    assert_eq!(
        AssertionFailure::from_detail_token(other.detail_token()),
        other,
        "every token below the mask is a fixed point"
    );
}

#[test]
// CEP:ID: CS-c109
// CEP:WHAT: Pins the crash store: records drain in exactly record order with verbatim reason and token, the store fills to exactly CRASH_CAPACITY, over-capacity records refuse with CrashStoreFull while the refused counter increments per refusal and the store contents are unchanged, and a popped slot is reusable with FIFO preserved.
// CEP:WHY: First-come-first-kept is the crash recorder's documented policy (the earliest panic is the root cause); the exact refusal count and untouched contents are what let the dump writer report the cascade truthfully (design.md 17.2).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_tests test_crash_recorder_fifo_and_fail_closed; Kani harness CS-b51.
fn test_crash_recorder_fifo_and_fail_closed() {
    let mut recorder = CrashRecorder::new();
    assert!(recorder.is_empty());
    assert_eq!(recorder.refused_count(), 0);

    assert_eq!(
        recorder.record(PanicReason::MemoryFault, CRASH_TOKEN_A),
        Ok(())
    );
    assert_eq!(
        recorder.record(PanicReason::NullDereference, CRASH_TOKEN_B),
        Ok(())
    );
    assert_eq!(
        recorder.record(PanicReason::WatchdogExpired, CRASH_TOKEN_C),
        Ok(())
    );
    assert_eq!(recorder.len(), CRASH_PRELOADED);
    assert_eq!(
        recorder.pop_next(),
        Some(PanicRecord {
            reason: PanicReason::MemoryFault,
            detail: CRASH_TOKEN_A
        })
    );
    assert_eq!(recorder.len(), CRASH_PRELOADED - 1);

    let mut filled = 0;
    while filled < CRASH_CAPACITY - (CRASH_PRELOADED - 1) {
        assert_eq!(
            recorder.record(PanicReason::StackOverflow, CRASH_TOKEN_A + filled as u64),
            Ok(())
        );
        filled += 1;
    }
    assert_eq!(recorder.len(), CRASH_CAPACITY);
    let before = recorder.state();
    assert_eq!(
        recorder.record(PanicReason::AssertionFailed, CRASH_TOKEN_B),
        Err(KlogError::CrashStoreFull)
    );
    assert_eq!(recorder.refused_count(), ONE_DROP);
    assert_eq!(
        recorder.record(PanicReason::AssertionFailed, CRASH_TOKEN_C),
        Err(KlogError::CrashStoreFull)
    );
    assert_eq!(recorder.refused_count(), EXPECTED_REFUSED);
    assert_eq!(
        recorder.state(),
        (before.0, before.1, EXPECTED_REFUSED),
        "refusals must not disturb the store contents"
    );

    assert_eq!(
        recorder.pop_next(),
        Some(PanicRecord {
            reason: PanicReason::NullDereference,
            detail: CRASH_TOKEN_B
        }),
        "FIFO order survives the refusals"
    );
    assert_eq!(
        recorder.record(PanicReason::AssertionFailed, CRASH_TOKEN_C),
        Ok(()),
        "a popped slot is reusable"
    );
    while recorder.pop_next().is_some() {
        assert!(recorder.len() <= CRASH_CAPACITY);
    }
    assert!(recorder.is_empty());
    assert_eq!(recorder.refused_count(), EXPECTED_REFUSED);
}

#[test]
// CEP:ID: CS-c110
// CEP:WHAT: Sweeps the full u8 range for all three closed discriminant sets (level, facility, panic reason): every registered code decodes to its variant and re-encodes to the same byte, every unregistered byte decodes to None, and every registered core message id (the full 1..MSG_CORE_LIMIT set) is distinct, nonzero, and below the limit.
// CEP:WHY: Closed-set totality over the whole byte range is the fail-closed guarantee for every untrusted discriminant; a sweep that missed a byte would leave a forged severity, source, or panic reason reachable (threat model TM-2), and an unswept message id would leave the registry's distinctness unpinned.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution (256 iterations per set).
// CEP:EVIDENCE: cargo test -p civ-klog --test klog_tests test_enum_codecs_total_over_code_space.
fn test_enum_codecs_total_over_code_space() {
    let mut code: u16 = 0;
    let mut levels = 0;
    let mut facilities = 0;
    let mut reasons = 0;
    while code < CODE_SWEEP_LIMIT {
        let byte = code as u8;
        if let Some(level) = LogLevel::from_u8(byte) {
            assert_eq!(level.as_u8(), byte);
            levels += 1;
        } else {
            assert!(byte > LogLevel::Debug.as_u8());
        }
        if let Some(facility) = LogFacility::from_u8(byte) {
            assert_eq!(facility.as_u8(), byte);
            facilities += 1;
        } else {
            assert!(byte > LogFacility::Rng.as_u8());
        }
        if let Some(reason) = PanicReason::from_u8(byte) {
            assert_eq!(reason.as_u8(), byte);
            reasons += 1;
        } else {
            assert!(byte > PanicReason::WatchdogExpired.as_u8());
        }
        code += 1;
    }
    assert_eq!(levels, u16::from(LogLevel::Debug.as_u8()) + 1);
    assert_eq!(facilities, u16::from(LogFacility::Rng.as_u8()) + 1);
    assert_eq!(reasons, u16::from(PanicReason::WatchdogExpired.as_u8()) + 1);

    let core_ids = [
        MSG_BOOT_START,
        MSG_BOOT_COMPLETE,
        MSG_RING_EVICT,
        MSG_RATE_LIMIT_DROP,
        MSG_ASSERTION_FAILED,
        MSG_MEMORY_EXHAUSTED,
        MSG_PROC_EXIT,
        MSG_SCHED_STARVATION,
        MSG_SYNC_SEQUENCE_OVERFLOW,
        MSG_INTERRUPT_STORM,
        MSG_EXCEPTION_UNHANDLED,
        MSG_HEAP_SLAB_EXHAUSTED,
        MSG_PANIC_RECORDED,
        MSG_TICK_DRIFT,
        MSG_VMM_MAP_CONFLICT,
        MSG_RNG_ENTROPY_LOW,
    ];
    let mut outer = 0;
    while outer < core_ids.len() {
        assert!(core_ids[outer] > MSG_RESERVED_ZERO);
        assert!(core_ids[outer] < MSG_CORE_LIMIT);
        let mut inner = 0;
        while inner < core_ids.len() {
            if inner != outer {
                assert_ne!(core_ids[outer], core_ids[inner], "ids must be distinct");
            }
            inner += 1;
        }
        outer += 1;
    }
    assert_eq!(MSG_RESERVED_ZERO, 0);
}
