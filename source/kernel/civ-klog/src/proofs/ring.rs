// CEP:FILE: source/kernel/civ-klog/src/proofs/ring.rs
// CEP:WHAT: The kernel log ring Kani harness: sequence strict monotonicity, the length bound, FIFO drain order matching log order, exact RingFull classification, and payload passthrough over bounded symbolic operation sequences under both overflow policies.
// CEP:WHY: Discharges the evidence-order obligations of design.md 3.1/17.2 (monotonic sequences, FIFO drain, bounded state, fail-closed refusal) mechanically; split into its own file to hold the FV-1 atomic-file bound (standards 62.5) with the bound statement attached to the harness it describes.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (FV-REFINEMENT below and verification/proof-registry.json); the sequence-ceiling arm is unreachable within 4 operations from sequence 0 (covered by test CS-c105 through the restoration constructor).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-klog --harness proof_ring_sequence_fifo_and_bound; log in verification/evidence/kani/proof_ring_sequence_fifo_and_bound.log.
// CEP:SECURITY: The shadow FIFO pins that only records written by log are readable, so no stale backing content can surface through the ring.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-klog --harness proof_ring_sequence_fifo_and_bound
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Exercises the exact kernel ring (no abstract model). Bounded: 3-slot ring, 4 nondeterministic log-or-pop operations, one symbolic timestamp token reused across logs, symbolic policy; the u64 sequence ceiling is out of model (covered by test CS-c105 through the restoration constructor).
// CEP:FV-AXIOMS: none
//! Ring harness for the kernel logging crate.

use crate::error::KlogError;
use crate::log::{KernelLog, OverflowPolicy, FIRST_SEQUENCE};
use crate::record::{LogFacility, LogLevel, LogRecord, MSG_ASSERTION_FAILED};

/// Ring backing size for the ring harness (small, so the eviction and
/// fail-closed arms are reachable inside 4 operations).
const PROOF_RING_CAPACITY: usize = 3;
/// Number of nondeterministic ring operations.
const PROOF_RING_OPS: usize = 4;

/// Harness: the ring's core invariants under bounded nondeterministic
/// operation sequences over both overflow policies: every successful
/// log's sequence is strictly greater than the previous successful
/// one's, the live length never exceeds the capacity and equals the
/// shadow FIFO's live length after every step, the ring's drain order
/// is exactly the log order, RingFull occurs only at capacity and only
/// under FailClosed, and the record payload (timestamp token) passes
/// through verbatim.
///
/// Model bound: 3-slot ring, 4 nondeterministic log-or-pop operations,
/// one symbolic timestamp token reused across logs, symbolic policy.
// CEP:ID: CS-b48
// CEP:WHAT: Proves sequence strict monotonicity, the length bound, FIFO drain order matching log order, exact RingFull classification, and payload passthrough over bounded symbolic sequences under both overflow policies.
// CEP:WHY: Discharges the evidence-order obligations of design.md 3.1/17.2: monotonic sequences and FIFO drain are what make the post-mortem record order trustworthy; the bound and classification pin the fail-closed contract.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the sequence-ceiling arm is unreachable within 4 operations from sequence 0 (covered by test CS-c105 through the restoration constructor).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-klog --harness proof_ring_sequence_fifo_and_bound; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(16)]
fn proof_ring_sequence_fifo_and_bound() {
    let mut backing = [LogRecord::EMPTY; PROOF_RING_CAPACITY];
    let choose_fail_closed: bool = kani::any();
    let policy = if choose_fail_closed {
        OverflowPolicy::FailClosed
    } else {
        OverflowPolicy::EvictOldest
    };
    let mut log = KernelLog::new_with_sequence(&mut backing, policy, FIRST_SEQUENCE).unwrap();
    let timestamp_token: u64 = kani::any();
    let mut shadow = [0u64; PROOF_RING_OPS];
    let mut shadow_head = 0usize;
    let mut shadow_tail = 0usize;
    let mut last_sequence: Option<u64> = None;
    let mut step = 0;
    while step < PROOF_RING_OPS {
        let do_log: bool = kani::any();
        if do_log {
            let outcome = log.log(
                LogLevel::Error,
                LogFacility::Kernel,
                MSG_ASSERTION_FAILED,
                timestamp_token,
                timestamp_token,
                timestamp_token,
            );
            match outcome {
                Ok(sequence) => {
                    if let Some(previous) = last_sequence {
                        assert!(sequence > previous, "sequence must strictly increase");
                    }
                    last_sequence = Some(sequence);
                    if shadow_tail - shadow_head == PROOF_RING_CAPACITY {
                        assert_eq!(policy, OverflowPolicy::EvictOldest, "eviction arm only");
                        shadow_head += 1;
                    }
                    shadow[shadow_tail] = sequence;
                    shadow_tail += 1;
                }
                Err(KlogError::RingFull) => {
                    assert_eq!(
                        policy,
                        OverflowPolicy::FailClosed,
                        "RingFull is fail-closed only"
                    );
                    assert_eq!(
                        shadow_tail - shadow_head,
                        PROOF_RING_CAPACITY,
                        "RingFull only at capacity"
                    );
                }
                Err(other) => assert!(false, "no other failure within the bound: {other:?}"),
            }
        } else {
            match log.pop_oldest() {
                Some(record) => {
                    assert!(
                        shadow_tail > shadow_head,
                        "a popped record must have been logged"
                    );
                    assert_eq!(
                        record.timestamp_token, timestamp_token,
                        "the payload must pass through verbatim"
                    );
                    shadow_head += 1;
                }
                None => assert_eq!(shadow_tail, shadow_head, "empty pop only when drained"),
            }
        }
        assert_eq!(
            log.len(),
            shadow_tail - shadow_head,
            "live length agreement"
        );
        assert!(log.len() <= log.capacity(), "the length bound");
        step += 1;
    }
    while shadow_head < shadow_tail {
        let record = log.pop_oldest().unwrap();
        assert_eq!(record.sequence, shadow[shadow_head], "FIFO drain order");
        shadow_head += 1;
    }
    assert!(
        log.pop_oldest().is_none(),
        "the ring must be exactly drained"
    );
    assert_eq!(log.len(), 0);
}
