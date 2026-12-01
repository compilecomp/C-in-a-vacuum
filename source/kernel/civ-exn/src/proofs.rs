// CEP:FILE: source/kernel/civ-exn/src/proofs.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the exception model: classification totality over every u8 vector, page-fault decode/encode round trip over every u32 code modulo the modeled mask, delivery-policy determinism and totality with the kernel-never-delivers property, the exception-counter bound with transactional refusal and reset, and the panic-record mapping totality with its token layout.
// CEP:WHY: design.md 3.7 and CIV-REQ-009 make fail-closed routing, codec exactness, the fault-storm bound, and panic-free totality mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source rather than by review.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: symbolic u8 vectors span the full range (the fail-closed arm included); symbolic u32 error codes span the full range with the modeled-mask bound declared per harness; the counters harness drives one symbolic token to the limit over a 2-slot backing; the policy and panic harnesses build contexts only through the validated public constructor. Per-harness unwind bounds are declared on every harness.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-exn --harness <name>; results and logs recorded in verification/proof-registry.json and verification/evidence/kani/.
// CEP:SECURITY: Harnesses model adversarial inputs with kani::any over the full u8 and u32 ranges where the threat model (security/threat_model.md) declares untrusted arguments.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-exn --harness <harness name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: the counters harness uses a 2-slot backing and drives one symbolic token through at most EXCEPTION_LIMIT plus two further record calls and one reset; the policy harness covers both modes, both nested values, and all u8 vectors through the validated constructor plus one symbolic page-fault error code; the panic harness covers all four verdicts by selector, both nested values, and one symbolic page-fault error code; unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the exhaustive host sweeps in tests/exn_tests.rs.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the exception model.
//!
//! Every harness runs against the same source the kernel ships; there is no
//! separate abstract model to drift out of sync. Bounds are declared per
//! harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::class::{Class, ExceptionClass, VECTOR_BOUND};
use crate::counters::{ExceptionCounters, EXCEPTION_LIMIT};
use crate::error::ExnError;
use crate::page_fault::{PageFaultCodec, BIT_ID, BIT_P, BIT_RSVD, BIT_U, BIT_W, MODELED_MASK};
use crate::panic::{
    PanicReason, PanicRecord, DETAIL_NESTED_BIT, DETAIL_PAGE_FAULT_BIT, DETAIL_VECTOR_MASK,
};
use crate::policy::{DeliveryPolicy, FaultContext, Mode, Verdict};

/// Selector mask for the four verdicts (two bits).
const PROOF_VERDICT_SELECTOR_MASK: u8 = 3;
/// Verdict selector value for DeliverToUser.
const PROOF_SELECT_DELIVER: u8 = 0;
/// Verdict selector value for FatalKernel.
const PROOF_SELECT_FATAL: u8 = 1;
/// Verdict selector value for ContainedRetry.
const PROOF_SELECT_RETRY: u8 = 2;
/// Backing slots in the counters harness.
const PROOF_COUNTER_SLOTS: usize = 2;

/// Harness: classification totality. For every u8 vector, classify returns
/// exactly one result without panicking: vectors below VECTOR_BOUND return
/// a class, every other vector returns Err(VectorOutOfRange), and no other
/// error variant is produced.
///
/// Model bound: the full u8 range (the fail-closed arm included); no loops
/// beyond the classify body.
// CEP:ID: CS-b37
// CEP:WHAT: Proves classification totality and the fail-closed boundary over every u8 vector.
// CEP:WHY: The kernel exception entry (design.md 3.1) routes on the delivered vector before any handler runs; a total, panic-free, fail-closed classification is the precondition for every downstream decision (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json): full u8 range, no operation sequences.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-exn --harness proof_classification_total; status per verification/proof-registry.json.
#[kani::proof]
#[kani::unwind(8)]
fn proof_classification_total() {
    let vector: u8 = kani::any();
    let outcome = ExceptionClass::classify(vector);
    match outcome {
        Ok(class) => {
            assert!(vector < VECTOR_BOUND, "in-range vector classified");
            assert!(
                class == Class::Fault
                    || class == Class::Trap
                    || class == Class::Abort
                    || class == Class::Interrupt
                    || class == Class::Reserved,
                "class is one of the closed set"
            );
        }
        Err(error) => {
            assert!(vector >= VECTOR_BOUND, "out-of-range vector refused");
            assert!(
                error == ExnError::VectorOutOfRange,
                "the only refusal is VectorOutOfRange"
            );
        }
    }
    assert!(
        ExceptionClass::classify(vector) == outcome,
        "classify is deterministic"
    );
}

/// Harness: page-fault codec round trip. For every u32 error code, decode
/// then encode reproduces exactly the modeled bits (the code masked to
/// bits 0..4), unknown_bits reports exactly the discarded bits, and every
/// decoded boolean equals its modeled bit. Additionally, every one of the
/// 32 modeled patterns round-trips exactly.
///
/// Model bound: the full u32 range with the modeled-mask equivalence; the
/// 32-pattern arm constrains the symbolic pattern to the mask.
// CEP:ID: CS-b38
// CEP:WHAT: Proves decode/encode exactness over every u32 code modulo the modeled mask and bit-level decode agreement.
// CEP:WHY: Bit-position drift between decode and encode is a silent corruption of fault semantics (a write decoded as a read misroutes copy-on-write); the machine-checked inverse pins the codec (design.md 3.7 page-fault handler input contract).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json): bits 5..31 are model-unknown and the round-trip property is stated modulo MODELED_MASK per the documented masking.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-exn --harness proof_page_fault_round_trip; status per verification/proof-registry.json.
#[kani::proof]
#[kani::unwind(8)]
fn proof_page_fault_round_trip() {
    let code: u32 = kani::any();
    let info = PageFaultCodec::decode(code);
    let reencoded = PageFaultCodec::encode(&info);
    let modeled = code & MODELED_MASK;
    assert!(reencoded == modeled, "encode(decode(code)) == code masked");
    assert!(
        PageFaultCodec::unknown_bits(code) == code & !MODELED_MASK,
        "unknown_bits reports exactly the discarded bits"
    );
    assert!(info.protection() == ((modeled & BIT_P) != 0));
    assert!(info.write() == ((modeled & BIT_W) != 0));
    assert!(info.user() == ((modeled & BIT_U) != 0));
    assert!(info.reserved() == ((modeled & BIT_RSVD) != 0));
    assert!(info.instruction() == ((modeled & BIT_ID) != 0));
    let pattern: u32 = kani::any();
    kani::assume(pattern <= MODELED_MASK);
    assert!(
        PageFaultCodec::encode(&PageFaultCodec::decode(pattern)) == pattern,
        "every 2^5 pattern round-trips exactly"
    );
}

/// Harness: policy determinism and totality. For every u8 vector, both
/// modes, and both nested values, decide returns exactly one verdict,
/// returns the same verdict on a repeated call, never panics, and never
/// returns DeliverToUser for a kernel-mode fault, a nested fault, or a
/// non-deliverable class; no input yields the declared-empty
/// ContainedRetry verdict; and the decoded page-fault bits never change
/// the verdict.
///
/// Model bound: all u8 vectors through the validated constructor (the
/// construction refusal arm included), both modes, both nested values, and
/// one symbolic page-fault error code on the page-fault vector.
// CEP:ID: CS-b39
// CEP:WHAT: Proves policy totality, determinism, and the kernel-never-delivers property over the full input space.
// CEP:WHY: The verdict routes exceptions between the user path and the kernel fatal path; one total deterministic function with the fail-closed default removes undefined routing (CIV-REQ-009), and the kernel-fatal guarantee is the security property of design.md 3.1 and 17.1.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json): full u8 vector range, both modes, both nested values, one symbolic page-fault error code.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-exn --harness proof_policy_total_deterministic; status per verification/proof-registry.json.
#[kani::proof]
#[kani::unwind(8)]
fn proof_policy_total_deterministic() {
    let policy = DeliveryPolicy;
    let vector: u8 = kani::any();
    let kernel_mode: bool = kani::any();
    let nested: bool = kani::any();
    let mode = if kernel_mode {
        Mode::Kernel
    } else {
        Mode::User
    };
    match FaultContext::new(vector) {
        Err(error) => {
            assert!(vector >= VECTOR_BOUND, "refusal is out-of-range only");
            assert!(error == ExnError::VectorOutOfRange);
        }
        Ok(context) => {
            let verdict = policy.decide(&context, mode, nested);
            assert!(
                policy.decide(&context, mode, nested) == verdict,
                "decide is deterministic"
            );
            assert!(
                verdict == Verdict::DeliverToUser
                    || verdict == Verdict::FatalKernel
                    || verdict == Verdict::ContainedRetry
                    || verdict == Verdict::NmiReserved,
                "exactly one closed verdict"
            );
            assert!(verdict != Verdict::ContainedRetry, "v1 declares none");
            if mode == Mode::Kernel {
                assert!(
                    verdict != Verdict::DeliverToUser,
                    "kernel-mode faults never deliver to user"
                );
            }
            if nested {
                assert!(
                    verdict != Verdict::DeliverToUser,
                    "nested faults never deliver"
                );
            }
            if let Ok(class) = ExceptionClass::classify(vector) {
                if !class.is_deliverable() {
                    assert!(
                        verdict != Verdict::DeliverToUser,
                        "non-deliverable classes never deliver"
                    );
                }
            }
            let code: u32 = kani::any();
            let bare = FaultContext::new(ExceptionClass::PAGE_FAULT).unwrap();
            let with_info = bare.with_page_fault(PageFaultCodec::decode(code)).unwrap();
            assert!(
                policy.decide(&with_info, mode, nested) == policy.decide(&bare, mode, nested),
                "decoded page-fault bits never change the verdict"
            );
        }
    }
}

/// Harness: counter bound. For any u64 token, recording never exceeds
/// EXCEPTION_LIMIT: exactly EXCEPTION_LIMIT records succeed, the next
/// refuses with TooManyFaults and leaves the count unchanged, reset frees
/// the slot, and the first record after reset succeeds at count one.
///
/// Model bound: 2-slot backing; one symbolic token over the full u64 range
/// driven through the limit; reset and one post-reset record.
// CEP:ID: CS-b40
// CEP:WHAT: Proves the fault-storm bound, the transactional refusal, and the reset semantics for any u64 token.
// CEP:WHY: The delivery livelock guard (design.md 3.7 and 17.1) is only real if the bound is mechanical: no count can pass the limit, the refusal mutates nothing, and reset restores a fresh start (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json): 2-slot backing, one symbolic token, at most EXCEPTION_LIMIT plus two record calls and one reset.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-exn --harness proof_counters_bounded; status per verification/proof-registry.json.
#[kani::proof]
#[kani::unwind(64)]
fn proof_counters_bounded() {
    let mut tokens = [0; PROOF_COUNTER_SLOTS];
    let mut counts = [0; PROOF_COUNTER_SLOTS];
    let mut registry = ExceptionCounters::new(&mut tokens, &mut counts).unwrap();
    let token: u64 = kani::any();
    let mut step: u16 = 0;
    let mut refusals: u16 = 0;
    while step <= EXCEPTION_LIMIT {
        match registry.record(token) {
            Ok(()) => {}
            Err(error) => {
                assert!(
                    error == ExnError::TooManyFaults,
                    "the only refusal on a live token is the limit"
                );
                refusals += 1;
            }
        }
        assert!(
            registry.count(token) <= EXCEPTION_LIMIT,
            "the count never exceeds the limit"
        );
        step += 1;
    }
    assert!(registry.count(token) == EXCEPTION_LIMIT);
    assert!(refusals == 1, "exactly the final drive step refused");
    let before = registry.count(token);
    let refusal = registry.record(token);
    assert!(refusal.is_err(), "the post-limit record refuses");
    assert!(
        registry.count(token) == before,
        "the refusal is transactional"
    );
    assert!(registry.reset(token).is_ok(), "reset frees the live slot");
    assert!(registry.count(token) == 0, "reset clears the count");
    assert!(registry.record(token).is_ok(), "a fresh record succeeds");
    assert!(registry.count(token) == 1, "the fresh record starts at one");
}

/// Harness: panic record totality and token layout. For every u8 vector,
/// every verdict selector, and both nested values, for_fault returns a
/// record without panicking; the detail token carries exactly the vector
/// in bits 0..7 and the nested flag in bit 16; the page-fault context sets
/// the page-fault-present flag in bit 17; the named-vector reason table
/// holds for machine check, double fault, and reserved-class vectors; and
/// a non-fatal verdict fails closed to CorruptState.
///
/// Model bound: full u8 vector range through the validated constructor,
/// all four verdicts by selector, both nested values, and one symbolic
/// page-fault error code on the page-fault vector.
// CEP:ID: CS-b41
// CEP:WHAT: Proves the panic-record mapping totality, the fail-closed non-fatal arm, the named-vector reason table, and the detail token layout.
// CEP:WHY: The crash recorder (design.md 17.2) consumes every fatal outcome through this mapping; an untaken branch or a wrong token field corrupts the crash record silently, so both are machine-checked.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json): full u8 range, four verdict selectors, both nested values, one symbolic page-fault code.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-exn --harness proof_panic_record_total; status per verification/proof-registry.json.
#[kani::proof]
#[kani::unwind(8)]
fn proof_panic_record_total() {
    let vector: u8 = kani::any();
    let nested: bool = kani::any();
    let selector: u8 = kani::any();
    let verdict = match selector & PROOF_VERDICT_SELECTOR_MASK {
        PROOF_SELECT_DELIVER => Verdict::DeliverToUser,
        PROOF_SELECT_FATAL => Verdict::FatalKernel,
        PROOF_SELECT_RETRY => Verdict::ContainedRetry,
        _ => Verdict::NmiReserved,
    };
    match FaultContext::new(vector) {
        Err(error) => {
            assert!(vector >= VECTOR_BOUND);
            assert!(error == ExnError::VectorOutOfRange);
        }
        Ok(context) => {
            let record = PanicRecord::for_fault(&context, verdict, nested);
            assert!(
                record.detail() & DETAIL_VECTOR_MASK == u64::from(vector),
                "token bits 0..7 carry the vector"
            );
            if nested {
                assert!(
                    record.detail() & DETAIL_NESTED_BIT != 0,
                    "token bit 16 carries the nested flag"
                );
            } else {
                assert!(record.detail() & DETAIL_NESTED_BIT == 0);
            }
            if !verdict.is_fatal() {
                assert!(
                    record.reason() == PanicReason::CorruptState,
                    "non-fatal verdicts fail closed to CorruptState"
                );
            }
            if vector == ExceptionClass::MACHINE_CHECK && verdict.is_fatal() {
                assert!(record.reason() == PanicReason::MachineCheck);
            }
            if vector == ExceptionClass::DOUBLE_FAULT && verdict.is_fatal() {
                assert!(record.reason() == PanicReason::DoubleFault);
            }
            if ExceptionClass::classify(vector) == Ok(Class::Reserved) && verdict.is_fatal() {
                assert!(record.reason() == PanicReason::CorruptState);
            }
            let code: u32 = kani::any();
            let pf_context = FaultContext::new(ExceptionClass::PAGE_FAULT)
                .unwrap()
                .with_page_fault(PageFaultCodec::decode(code))
                .unwrap();
            let pf_record = PanicRecord::for_fault(&pf_context, verdict, nested);
            assert!(
                pf_record.detail() & DETAIL_PAGE_FAULT_BIT != 0,
                "token bit 17 carries page-fault presence"
            );
        }
    }
}
