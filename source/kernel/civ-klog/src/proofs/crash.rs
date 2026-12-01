// CEP:FILE: source/kernel/civ-klog/src/proofs/crash.rs
// CEP:WHAT: The crash store Kani harness: boundedness (length never exceeds CRASH_CAPACITY), exact refusal classification and refused-counter accounting, refusal transactionality, FIFO drain order, and verbatim payload passthrough over bounded symbolic operation sequences.
// CEP:WHY: Discharges the design.md 17.2 crash-recorder obligations mechanically (the first-evidence-wins store must refuse, never evict, at capacity, and the refusal must be counted); split into its own file to hold the FV-1 atomic-file bound (standards 62.5) with the bound statement attached to the harness it describes.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (FV-REFINEMENT below and verification/proof-registry.json); reasons are drawn from the closed five-variant set (from_u8 totality over the full u8 range is covered by test CS-c110).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-klog --harness proof_crash_store_bounded_and_fifo; log in verification/evidence/kani/proof_crash_store_bounded_and_fifo.log.
// CEP:SECURITY: Detail tokens over the full u64 range model producer-controlled (and dump-readable) panic evidence; the store cannot be coaxed past its bound.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-klog --harness proof_crash_store_bounded_and_fifo
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Exercises the exact kernel crash store (no abstract model). Bounded: 10 nondeterministic record-or-pop operations (above CRASH_CAPACITY, so the refusal arm is reachable) with reasons from the closed five-variant set through a symbolic selector and detail tokens over the full u64 range.
// CEP:FV-AXIOMS: none
//! Crash-store harness for the kernel logging crate.

use crate::crash::{
    CrashRecorder, PanicReason, CRASH_CAPACITY, REASON_ASSERTION_CODE, REASON_COUNT,
    REASON_MEMORY_CODE, REASON_NULL_CODE, REASON_STACK_CODE, REASON_WATCHDOG_CODE,
};
use crate::error::KlogError;

/// Number of nondeterministic crash-store operations (above
/// CRASH_CAPACITY, so the refusal arm is reachable).
const PROOF_CRASH_OPS: usize = 10;

/// Harness: the crash store is bounded, exactly classified, and FIFO.
/// Over bounded nondeterministic (reason, token, record-or-pop)
/// sequences: the stored length never exceeds CRASH_CAPACITY, an Ok
/// record happens only below capacity and a CrashStoreFull refusal only
/// at capacity with the refused counter incremented by exactly one, the
/// store contents are unchanged on refusal, the drained order is
/// exactly the record order, and every popped record carries the reason
/// and token verbatim.
///
/// Model bound: 10 operations (above CRASH_CAPACITY, so the refusal
/// arm is reachable), reasons over the full five-variant set, detail
/// tokens over the full u64 range.
// CEP:ID: CS-b51
// CEP:WHAT: Proves the crash store's boundedness (length <= CRASH_CAPACITY), exact refusal classification and counter accounting, refusal transactionality, FIFO drain order, and verbatim payload passthrough over bounded symbolic operation sequences.
// CEP:WHY: Discharges the design.md 17.2 crash-recorder obligations: the first-evidence-wins store must refuse (never evict) at capacity, the refusal must be counted, and the dump writer's drain order must be the cascade order.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); reasons are drawn from the closed five-variant set (from_u8 totality over the full u8 range is covered by test CS-c110).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-klog --harness proof_crash_store_bounded_and_fifo; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(16)]
fn proof_crash_store_bounded_and_fifo() {
    let mut recorder = CrashRecorder::new();
    let mut shadow_reasons = [PanicReason::AssertionFailed; PROOF_CRASH_OPS];
    let mut shadow_details = [0u64; PROOF_CRASH_OPS];
    let mut shadow_head = 0usize;
    let mut shadow_tail = 0usize;
    let mut step = 0;
    while step < PROOF_CRASH_OPS {
        let reason_selector: u8 = kani::any();
        let reason = match reason_selector % REASON_COUNT {
            REASON_ASSERTION_CODE => PanicReason::AssertionFailed,
            REASON_MEMORY_CODE => PanicReason::MemoryFault,
            REASON_NULL_CODE => PanicReason::NullDereference,
            REASON_STACK_CODE => PanicReason::StackOverflow,
            REASON_WATCHDOG_CODE => PanicReason::WatchdogExpired,
            _ => PanicReason::AssertionFailed,
        };
        let detail: u64 = kani::any();
        let do_record: bool = kani::any();
        if do_record {
            let refused_before = recorder.refused;
            let store_before = (recorder.head, recorder.len);
            match recorder.record(reason, detail) {
                Ok(()) => {
                    assert!(
                        shadow_tail - shadow_head < CRASH_CAPACITY,
                        "Ok only below capacity"
                    );
                    shadow_reasons[shadow_tail] = reason;
                    shadow_details[shadow_tail] = detail;
                    shadow_tail += 1;
                }
                Err(KlogError::CrashStoreFull) => {
                    assert_eq!(
                        shadow_tail - shadow_head,
                        CRASH_CAPACITY,
                        "refusal only at capacity"
                    );
                    assert_eq!(
                        recorder.refused,
                        refused_before + 1,
                        "the refused counter is exact"
                    );
                    assert_eq!(
                        (recorder.head, recorder.len),
                        store_before,
                        "refusal keeps the store contents unchanged"
                    );
                }
                Err(other) => assert!(false, "no other failure: {other:?}"),
            }
        } else {
            match recorder.pop_next() {
                Some(record) => {
                    assert!(
                        shadow_tail > shadow_head,
                        "a popped record must have been stored"
                    );
                    assert_eq!(
                        record.reason, shadow_reasons[shadow_head],
                        "FIFO reason order"
                    );
                    assert_eq!(
                        record.detail, shadow_details[shadow_head],
                        "FIFO token order"
                    );
                    shadow_head += 1;
                }
                None => assert_eq!(shadow_tail, shadow_head, "empty pop only when drained"),
            }
        }
        assert!(recorder.len() <= CRASH_CAPACITY, "the crash-store bound");
        assert_eq!(
            recorder.len(),
            shadow_tail - shadow_head,
            "live length agreement"
        );
        step += 1;
    }
    while shadow_head < shadow_tail {
        let record = recorder.pop_next().unwrap();
        assert_eq!(
            record.reason, shadow_reasons[shadow_head],
            "drain FIFO reasons"
        );
        assert_eq!(
            record.detail, shadow_details[shadow_head],
            "drain FIFO tokens"
        );
        shadow_head += 1;
    }
    assert!(
        recorder.pop_next().is_none(),
        "the store must be exactly drained"
    );
    assert_eq!(recorder.len(), 0);
}
