// CEP:FILE: source/kernel/civ-exn/tests/exn_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the exception model: classification totality over every u8 with the pinned 32-entry vector table, page-fault codec bit semantics with the full modeled-pattern round trip and unknown-bit masking, user-delivery and fatal-path policy decisions with the exhaustive (vector, mode, nested) sweep, fail-closed fault contexts with the fixed error display strings, the fault-storm counter bound with transactional refusals and any-token acceptance, and the panic-record reason mapping with its detail token layout.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.7 makes fail-closed classification, codec exactness, deterministic routing, the fault-storm bound, and bounded panic records the properties the kernel entry depends on before any handler exists.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for snapshots, none in the code under test; the pinned vector table mirrors the const table in the crate, so a drift fails both sides of the assertion.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-exn output recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model adversarial callers: out-of-range vectors, contradictory page-fault contexts, garbage counter backings, saturated fault-storm counters, unregistered resets, non-fatal verdicts reaching the panic recorder.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-exn ExceptionClass, PageFaultCodec, DeliveryPolicy, FaultContext, ExceptionCounters, PanicRecord, ExnError
// CEP:TEST-QUOTA: 10 scenarios per change; Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%); happy paths are embedded in the delivery and codec scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-exn output recorded in verification/evidence/test-run.log

//! Adversarial tests for the exception model.

use civ_exn::{
    Class, DeliveryPolicy, ExceptionClass, ExceptionCounters, ExnError, FaultContext, Mode,
    PageFaultCodec, PageFaultInfo, PanicReason, PanicRecord, Verdict, VECTOR_BOUND,
};

use civ_exn::{
    BIT_ID, BIT_P, BIT_RSVD, BIT_U, BIT_W, DETAIL_NESTED_BIT, DETAIL_PAGE_FAULT_BIT,
    DETAIL_VECTOR_MASK, DETAIL_VERDICT_SHIFT, EXCEPTION_LIMIT, MODELED_MASK,
};

use civ_exn::panic::DETAIL_VERDICT_FATAL;

/// Counter backing slots for the registry scenarios.
const COUNTER_SLOTS: usize = 3;
/// First fault-storm thread token.
const TID_A: u64 = 7;
/// Second fault-storm thread token.
const TID_B: u64 = 9;
/// Third fault-storm thread token.
const TID_C: u64 = 11;
/// Fourth fault-storm thread token (the overflow probe).
const TID_D: u64 = 13;
/// Garbage token proving construction zeroing.
const TID_DIRTY: u64 = 0xfeed_face;
/// Custom panic detail token.
const TID_DETAIL: u64 = 0xdead_beef;
/// Page-fault code with model-unknown bits and no modeled bits.
const HIGH_BITS_CODE: u32 = 0xffff_ffe0;
/// Page-fault code with model-unknown bits and all modeled bits.
const ALL_BITS_CODE: u32 = 0xffff_ffff;
/// Page-fault code with the write bit only.
const WRITE_CODE: u32 = BIT_W;
/// Mask of one 8-bit field of the panic detail token.
const FIELD_MASK: u64 = 0xff;
/// Mismatched length for the invalid-backing scenario.
const MISMATCHED_LENGTH: usize = 2;
/// Expected count after two records of one token.
const COUNT_TWO: u16 = 2;
/// Expected count after three records of one token.
const COUNT_THREE: u16 = 3;
/// The pinned vector table: (vector constant, expected class), indexed by vector.
const PINNED_VECTORS: [(u8, Class); 32] = [
    (ExceptionClass::DIVIDE_ERROR, Class::Fault),
    (ExceptionClass::DEBUG, Class::Trap),
    (ExceptionClass::NMI, Class::Interrupt),
    (ExceptionClass::BREAKPOINT, Class::Trap),
    (ExceptionClass::OVERFLOW, Class::Trap),
    (ExceptionClass::BOUND_RANGE, Class::Fault),
    (ExceptionClass::INVALID_OPCODE, Class::Fault),
    (ExceptionClass::DEVICE_NOT_AVAILABLE, Class::Fault),
    (ExceptionClass::DOUBLE_FAULT, Class::Abort),
    (ExceptionClass::COPROCESSOR_SEGMENT_OVERRUN, Class::Fault),
    (ExceptionClass::INVALID_TSS, Class::Fault),
    (ExceptionClass::SEGMENT_NOT_PRESENT, Class::Fault),
    (ExceptionClass::STACK_FAULT, Class::Fault),
    (ExceptionClass::GENERAL_PROTECTION, Class::Fault),
    (ExceptionClass::PAGE_FAULT, Class::Fault),
    (ExceptionClass::VECTOR_RESERVED_15, Class::Reserved),
    (ExceptionClass::X87_FP, Class::Fault),
    (ExceptionClass::ALIGNMENT_CHECK, Class::Fault),
    (ExceptionClass::MACHINE_CHECK, Class::Abort),
    (ExceptionClass::SIMD_FP, Class::Fault),
    (ExceptionClass::VIRTUALIZATION, Class::Fault),
    (ExceptionClass::CONTROL_PROTECTION, Class::Fault),
    (ExceptionClass::VECTOR_RESERVED_22, Class::Reserved),
    (ExceptionClass::VECTOR_RESERVED_23, Class::Reserved),
    (ExceptionClass::VECTOR_RESERVED_24, Class::Reserved),
    (ExceptionClass::VECTOR_RESERVED_25, Class::Reserved),
    (ExceptionClass::VECTOR_RESERVED_26, Class::Reserved),
    (ExceptionClass::VECTOR_RESERVED_27, Class::Reserved),
    (ExceptionClass::HV_INJECTION, Class::Abort),
    (ExceptionClass::VMM_COMMUNICATION, Class::Fault),
    (ExceptionClass::SECURITY, Class::Abort),
    (ExceptionClass::VECTOR_RESERVED_31, Class::Reserved),
];

#[test]
// CEP:ID: CS-c82
// CEP:WHAT: Sweeps every u8 vector: in-range vectors classify, vectors at and above VECTOR_BOUND refuse with VectorOutOfRange, representative vectors pin their classes, and classify is deterministic.
// CEP:WHY: The kernel exception entry routes on an untrusted vector before any handler runs; totality and the exact fail-closed boundary are the first properties the routing depends on (CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the pinned representatives mirror the const table in the crate.
// CEP:COST: offline; one full u8 sweep plus constant comparisons.
// CEP:EVIDENCE: cargo test -p civ-exn test_classify_total_and_boundary.
fn test_classify_total_and_boundary() {
    let mut vector = 0u8;
    while vector < VECTOR_BOUND {
        assert!(
            ExceptionClass::classify(vector).is_ok(),
            "in-range vector {vector} must classify"
        );
        vector += 1;
    }
    while vector != u8::MAX {
        assert_eq!(
            ExceptionClass::classify(vector),
            Err(ExnError::VectorOutOfRange),
            "vector {vector} must fail closed"
        );
        vector += 1;
    }
    assert_eq!(
        ExceptionClass::classify(u8::MAX),
        Err(ExnError::VectorOutOfRange)
    );
    assert_eq!(
        ExceptionClass::classify(VECTOR_BOUND),
        Err(ExnError::VectorOutOfRange)
    );
    assert_eq!(
        ExceptionClass::classify(ExceptionClass::DIVIDE_ERROR),
        Ok(Class::Fault)
    );
    assert_eq!(
        ExceptionClass::classify(ExceptionClass::NMI),
        Ok(Class::Interrupt)
    );
    assert_eq!(
        ExceptionClass::classify(ExceptionClass::DOUBLE_FAULT),
        Ok(Class::Abort)
    );
    assert_eq!(
        ExceptionClass::classify(ExceptionClass::MACHINE_CHECK),
        Ok(Class::Abort)
    );
    assert_eq!(
        ExceptionClass::classify(ExceptionClass::VMM_COMMUNICATION),
        Ok(Class::Fault)
    );
    assert_eq!(
        ExceptionClass::classify(ExceptionClass::SECURITY),
        Ok(Class::Abort)
    );
    assert_eq!(
        ExceptionClass::classify(ExceptionClass::VECTOR_RESERVED_31),
        Ok(Class::Reserved)
    );
    assert_eq!(
        ExceptionClass::classify(ExceptionClass::DEBUG),
        ExceptionClass::classify(ExceptionClass::DEBUG),
        "classify is deterministic"
    );
}

#[test]
// CEP:ID: CS-c83
// CEP:WHAT: Pins every named vector constant to its table index and its recorded class over the full 32-entry table.
// CEP:WHY: A drifted vector constant silently reroutes a handler to the wrong class; the index and class pins make the named-constant surface and the const table agree mechanically.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the table length equals VECTOR_BOUND.
// CEP:COST: offline; 32 comparisons.
// CEP:EVIDENCE: cargo test -p civ-exn test_vector_constants_pinned.
fn test_vector_constants_pinned() {
    let mut index = 0;
    while index < PINNED_VECTORS.len() {
        let (vector, expected) = PINNED_VECTORS[index];
        assert_eq!(
            usize::from(vector),
            index,
            "vector constant {vector} must equal its table index"
        );
        assert_eq!(
            ExceptionClass::classify(vector),
            Ok(expected),
            "vector {vector} class must match the pinned table"
        );
        index += 1;
    }
    assert_eq!(PINNED_VECTORS.len(), usize::from(VECTOR_BOUND));
    assert!(Class::Fault.is_deliverable());
    assert!(Class::Trap.is_deliverable());
    assert!(!Class::Abort.is_deliverable());
    assert!(!Class::Interrupt.is_deliverable());
    assert!(!Class::Reserved.is_deliverable());
}

#[test]
// CEP:ID: CS-c84
// CEP:WHAT: Decodes every modeled bit pattern, asserts each decoded boolean equals its bit, round-trips every pattern exactly, and proves the unknown-bit masking and the manual constructor.
// CEP:WHY: A codec that decodes a write as a read misroutes copy-on-write and write-protection delivery; bit-exact decode, the exact inverse, and honest masking are the codec's correctness contract (design.md 3.7 page-fault handler).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the modeled bits are 0..4 per the module assumption.
// CEP:COST: offline; 32 pattern iterations.
// CEP:EVIDENCE: cargo test -p civ-exn test_page_fault_decode_bits_and_round_trip.
fn test_page_fault_decode_bits_and_round_trip() {
    let absent = PageFaultCodec::decode(0);
    assert!(!absent.protection());
    assert!(!absent.write());
    assert!(!absent.user());
    assert!(!absent.reserved());
    assert!(!absent.instruction());
    let protection = PageFaultCodec::decode(BIT_P);
    assert!(protection.protection());
    assert!(!protection.write());
    let write = PageFaultCodec::decode(WRITE_CODE);
    assert!(write.write());
    assert!(!write.protection());
    let user = PageFaultCodec::decode(BIT_U);
    assert!(user.user());
    let reserved = PageFaultCodec::decode(BIT_RSVD);
    assert!(reserved.reserved());
    let instruction = PageFaultCodec::decode(BIT_ID);
    assert!(instruction.instruction());
    let mut pattern = 0u32;
    while pattern <= MODELED_MASK {
        let info = PageFaultCodec::decode(pattern);
        assert_eq!(
            PageFaultCodec::encode(&info),
            pattern,
            "pattern {pattern} must round-trip exactly"
        );
        assert_eq!(info.protection(), (pattern & BIT_P) != 0);
        assert_eq!(info.write(), (pattern & BIT_W) != 0);
        assert_eq!(info.user(), (pattern & BIT_U) != 0);
        assert_eq!(info.reserved(), (pattern & BIT_RSVD) != 0);
        assert_eq!(info.instruction(), (pattern & BIT_ID) != 0);
        pattern += 1;
    }
    assert_eq!(
        PageFaultCodec::encode(&PageFaultCodec::decode(HIGH_BITS_CODE)),
        0,
        "unknown bits are masked on decode"
    );
    assert_eq!(PageFaultCodec::unknown_bits(HIGH_BITS_CODE), HIGH_BITS_CODE);
    assert_eq!(
        PageFaultCodec::encode(&PageFaultCodec::decode(ALL_BITS_CODE)),
        MODELED_MASK
    );
    assert_eq!(
        PageFaultCodec::unknown_bits(ALL_BITS_CODE),
        ALL_BITS_CODE & !MODELED_MASK
    );
    assert_eq!(PageFaultCodec::unknown_bits(MODELED_MASK), 0);
    let manual = PageFaultInfo::new(true, true, true, true, true);
    assert_eq!(PageFaultCodec::encode(&manual), MODELED_MASK);
    assert_eq!(PageFaultCodec::decode(MODELED_MASK), manual);
}

#[test]
// CEP:ID: CS-c85
// CEP:WHAT: Decides the user-delivery verdict for every deliverable-class representative vector in user mode without nesting, and proves nesting, kernel mode, and the decoded page-fault payload cannot reach the user path or change the verdict.
// CEP:WHY: design.md 3.7 user exception delivery is the only path to user space; the positive path and the three negative guards (nested, kernel mode, payload invariance) are its routing contract.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; deliverable classes are fault and trap.
// CEP:COST: offline; six representative vectors plus three guards.
// CEP:EVIDENCE: cargo test -p civ-exn test_policy_user_delivery_paths.
fn test_policy_user_delivery_paths() {
    let policy = DeliveryPolicy;
    let deliverable = [
        ExceptionClass::DIVIDE_ERROR,
        ExceptionClass::DEBUG,
        ExceptionClass::BREAKPOINT,
        ExceptionClass::INVALID_OPCODE,
        ExceptionClass::GENERAL_PROTECTION,
        ExceptionClass::PAGE_FAULT,
    ];
    let mut index = 0;
    while index < deliverable.len() {
        let context =
            FaultContext::new(deliverable[index]).expect("in-range vector constructs a context");
        assert_eq!(
            policy.decide(&context, Mode::User, false),
            Verdict::DeliverToUser,
            "user-mode non-nested fault or trap delivers"
        );
        index += 1;
    }
    let context = FaultContext::new(ExceptionClass::PAGE_FAULT)
        .expect("page-fault vector constructs a context");
    assert_eq!(
        policy.decide(&context, Mode::User, true),
        Verdict::FatalKernel,
        "nested delivery attempts are fatal"
    );
    assert_eq!(
        policy.decide(&context, Mode::Kernel, false),
        Verdict::FatalKernel,
        "kernel-mode faults are fatal"
    );
    let with_info = context
        .with_page_fault(PageFaultCodec::decode(WRITE_CODE))
        .expect("page-fault context accepts decoded information");
    assert_eq!(
        policy.decide(&with_info, Mode::User, false),
        Verdict::DeliverToUser,
        "decoded page-fault bits are payload, not verdict input"
    );
    assert_eq!(
        policy.decide(&with_info, Mode::User, false),
        policy.decide(&context, Mode::User, false),
        "the verdict is payload-invariant"
    );
}

#[test]
// CEP:ID: CS-c86
// CEP:WHAT: Routes the NMI and machine-check vectors to NmiReserved in every mode and nesting state, and every abort and reserved vector to FatalKernel in every mode and nesting state.
// CEP:WHY: design.md 3.7 separates NMI handling and machine-check handling from user delivery, and reserved vectors signal corrupt state; the exhaustive mode/nesting sweep over those vectors pins the fatal routing.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; eight vectors by four mode/nesting combinations.
// CEP:EVIDENCE: cargo test -p civ-exn test_policy_fatal_and_reserved_paths.
fn test_policy_fatal_and_reserved_paths() {
    let policy = DeliveryPolicy;
    let reserved_fatal = [ExceptionClass::NMI, ExceptionClass::MACHINE_CHECK];
    let mut index = 0;
    while index < reserved_fatal.len() {
        let context =
            FaultContext::new(reserved_fatal[index]).expect("in-range vector constructs a context");
        for mode in [Mode::Kernel, Mode::User] {
            for nested in [false, true] {
                assert_eq!(
                    policy.decide(&context, mode, nested),
                    Verdict::NmiReserved,
                    "NMI and machine check route to the fatal path"
                );
            }
        }
        index += 1;
    }
    let abort_or_reserved = [
        ExceptionClass::DOUBLE_FAULT,
        ExceptionClass::HV_INJECTION,
        ExceptionClass::SECURITY,
        ExceptionClass::VECTOR_RESERVED_15,
        ExceptionClass::VECTOR_RESERVED_22,
        ExceptionClass::VECTOR_RESERVED_31,
    ];
    let mut position = 0;
    while position < abort_or_reserved.len() {
        let context = FaultContext::new(abort_or_reserved[position])
            .expect("in-range vector constructs a context");
        for mode in [Mode::Kernel, Mode::User] {
            for nested in [false, true] {
                assert_eq!(
                    policy.decide(&context, mode, nested),
                    Verdict::FatalKernel,
                    "aborts and reserved vectors are fatal in every mode"
                );
            }
        }
        position += 1;
    }
}

#[test]
// CEP:ID: CS-c87
// CEP:WHAT: Sweeps every vector below VECTOR_BOUND with both modes and both nesting values: the verdict is always one of the closed set, never ContainedRetry, never DeliverToUser for kernel mode, nesting, or non-deliverable classes, DeliverToUser only for user-mode non-nested deliverable classes, and always deterministic.
// CEP:WHY: The exhaustive sweep is the host mirror of Kani CS-b39: no (vector, mode, nested) combination yields the declared-empty verdict or leaks a kernel fault to the user path.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; 32 vectors by four mode/nesting combinations.
// CEP:EVIDENCE: cargo test -p civ-exn test_policy_total_sweep_no_contained_retry.
fn test_policy_total_sweep_no_contained_retry() {
    let policy = DeliveryPolicy;
    let mut vector = 0u8;
    while vector < VECTOR_BOUND {
        let context = FaultContext::new(vector).expect("in-range vector constructs a context");
        for mode in [Mode::Kernel, Mode::User] {
            for nested in [false, true] {
                let verdict = policy.decide(&context, mode, nested);
                assert!(
                    verdict == Verdict::DeliverToUser
                        || verdict == Verdict::FatalKernel
                        || verdict == Verdict::NmiReserved,
                    "verdict must be one of the non-empty closed set"
                );
                assert_ne!(
                    verdict,
                    Verdict::ContainedRetry,
                    "v1 declares no contained kernel fault"
                );
                assert_eq!(
                    policy.decide(&context, mode, nested),
                    verdict,
                    "decide is deterministic"
                );
                if mode == Mode::Kernel || nested {
                    assert_ne!(
                        verdict,
                        Verdict::DeliverToUser,
                        "kernel mode and nesting never deliver"
                    );
                }
                if verdict == Verdict::DeliverToUser {
                    assert_eq!(mode, Mode::User);
                    assert!(!nested);
                    let class =
                        ExceptionClass::classify(vector).expect("in-range vector classifies");
                    assert!(
                        class.is_deliverable(),
                        "only deliverable classes reach the user path"
                    );
                }
            }
        }
        vector += 1;
    }
}

#[test]
// CEP:ID: CS-c88
// CEP:WHAT: Rejects out-of-range vectors at context construction, rejects page-fault information on a non-page-fault vector, round-trips the context accessors, and pins every ExnError display string.
// CEP:WHY: The fault context is the policy's only input; fail-closed construction and contradictory-context rejection keep every downstream decision a function of validated state, and the fixed display strings keep the diagnostics from drifting (standards Law 8).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline; constant comparisons and six display renders.
// CEP:EVIDENCE: cargo test -p civ-exn test_fault_context_fail_closed.
fn test_fault_context_fail_closed() {
    assert_eq!(
        FaultContext::new(VECTOR_BOUND),
        Err(ExnError::VectorOutOfRange)
    );
    assert_eq!(FaultContext::new(u8::MAX), Err(ExnError::VectorOutOfRange));
    let context = FaultContext::new(ExceptionClass::PAGE_FAULT)
        .expect("page-fault vector constructs a context");
    assert_eq!(context.vector(), ExceptionClass::PAGE_FAULT);
    assert!(context.page_fault().is_none());
    let completed = context
        .with_page_fault(PageFaultCodec::decode(WRITE_CODE))
        .expect("page-fault context accepts decoded information");
    assert_eq!(
        completed.page_fault(),
        Some(PageFaultCodec::decode(WRITE_CODE))
    );
    assert_eq!(completed.vector(), ExceptionClass::PAGE_FAULT);
    let other = FaultContext::new(ExceptionClass::GENERAL_PROTECTION)
        .expect("general-protection vector constructs a context");
    assert_eq!(
        other.with_page_fault(PageFaultCodec::decode(WRITE_CODE)),
        Err(ExnError::InvalidContext),
        "only the page-fault vector accepts error-code information"
    );
    assert_eq!(
        ExnError::InvalidArgument.to_string(),
        "invalid backing or argument for exception model"
    );
    assert_eq!(
        ExnError::VectorOutOfRange.to_string(),
        "exception vector outside the architectural 0..32 set"
    );
    assert_eq!(
        ExnError::InvalidContext.to_string(),
        "page-fault context attached to a non-page-fault vector"
    );
    assert_eq!(
        ExnError::TooManyFaults.to_string(),
        "thread exceeded the exception delivery limit"
    );
    assert_eq!(
        ExnError::RegistryFull.to_string(),
        "exception counter registry has no free slot"
    );
    assert_eq!(
        ExnError::NotRegistered.to_string(),
        "thread token is not registered in the counter registry"
    );
}

#[test]
// CEP:ID: CS-c89
// CEP:WHAT: Drives one thread to the exception limit, proves the TooManyFaults refusal is transactional, proves reset frees the slot and a fresh record restarts at one, and proves RegistryFull and NotRegistered refusals with unchanged state.
// CEP:WHY: The fault-storm bound is the delivery livelock guard (design.md 3.7 and 17.1); the bound, the transactional refusals, and the reset-on-delivery semantics are the registry's correctness contract.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; three counter slots.
// CEP:COST: offline; one limit drive plus a handful of refusals.
// CEP:EVIDENCE: cargo test -p civ-exn test_counters_limit_storm_and_transactional.
fn test_counters_limit_storm_and_transactional() {
    let mut tokens = [0; COUNTER_SLOTS];
    let mut counts = [0; COUNTER_SLOTS];
    let mut registry = ExceptionCounters::new(&mut tokens, &mut counts)
        .expect("valid backing constructs the registry");
    assert!(registry.record(TID_A).is_ok());
    assert_eq!(registry.count(TID_A), 1);
    while registry.count(TID_A) < EXCEPTION_LIMIT {
        assert!(registry.record(TID_A).is_ok());
    }
    assert_eq!(registry.count(TID_A), EXCEPTION_LIMIT);
    assert_eq!(
        registry.record(TID_A),
        Err(ExnError::TooManyFaults),
        "the record past the limit refuses"
    );
    assert_eq!(
        registry.count(TID_A),
        EXCEPTION_LIMIT,
        "the refusal is transactional"
    );
    assert!(registry.reset(TID_A).is_ok(), "reset frees the live slot");
    assert_eq!(registry.count(TID_A), 0);
    assert!(registry.record(TID_A).is_ok());
    assert_eq!(registry.count(TID_A), 1, "a fresh record restarts at one");
    assert_eq!(
        registry.reset(u64::MAX),
        Err(ExnError::NotRegistered),
        "resetting an unknown token refuses"
    );
    assert!(registry.record(TID_B).is_ok());
    assert!(registry.record(TID_C).is_ok());
    assert_eq!(
        registry.record(TID_D),
        Err(ExnError::RegistryFull),
        "a new token with no free slot refuses"
    );
    assert_eq!(registry.count(TID_A), 1);
    assert_eq!(registry.count(TID_B), 1);
    assert_eq!(registry.count(TID_C), 1, "the full refusal changes nothing");
    assert!(registry.record(TID_B).is_ok());
    assert_eq!(
        registry.count(TID_B),
        COUNT_TWO,
        "a full registry still serves live tokens"
    );
    assert_eq!(registry.count(TID_D), 0);
}

#[test]
// CEP:ID: CS-c90
// CEP:WHAT: Accepts every u64 token shape (zero, one, the maximum, arbitrary values) with independent counts, and rejects structurally invalid counter backings while proving construction zeroing over garbage contents.
// CEP:WHY: Thread tokens are untrusted opaque identifiers (the Kani harness makes them fully symbolic); the host matrix pins the extreme shapes, the independence of live slots, and the zeroing that makes garbage backing safe.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; three counter slots.
// CEP:COST: offline; constant work.
// CEP:EVIDENCE: cargo test -p civ-exn test_counters_any_token_accepted.
fn test_counters_any_token_accepted() {
    let mut short_tokens = [0; 1];
    let mut long_counts = [0; MISMATCHED_LENGTH];
    assert!(
        matches!(
            ExceptionCounters::new(&mut short_tokens, &mut long_counts),
            Err(ExnError::InvalidArgument)
        ),
        "mismatched backing lengths refuse"
    );
    let mut empty_tokens: [u64; 0] = [];
    let mut empty_counts: [u16; 0] = [];
    assert!(
        matches!(
            ExceptionCounters::new(&mut empty_tokens, &mut empty_counts),
            Err(ExnError::InvalidArgument)
        ),
        "empty backing refuses"
    );
    let mut dirty_tokens = [TID_DIRTY; COUNTER_SLOTS];
    let mut dirty_counts = [EXCEPTION_LIMIT; COUNTER_SLOTS];
    let mut registry = ExceptionCounters::new(&mut dirty_tokens, &mut dirty_counts)
        .expect("valid backing constructs the registry");
    assert_eq!(
        registry.count(TID_DIRTY),
        0,
        "construction zeroes garbage counts"
    );
    assert!(registry.record(0).is_ok(), "token zero is accepted");
    assert!(registry.record(1).is_ok(), "token one is accepted");
    assert!(
        registry.record(u64::MAX).is_ok(),
        "the maximum token is accepted"
    );
    assert!(registry.record(0).is_ok());
    assert!(registry.record(u64::MAX).is_ok());
    assert!(registry.record(u64::MAX).is_ok());
    assert_eq!(registry.count(0), COUNT_TWO, "counts are per token");
    assert_eq!(registry.count(1), 1);
    assert_eq!(registry.count(u64::MAX), COUNT_THREE);
    assert!(registry.reset(1).is_ok());
    assert_eq!(registry.count(1), 0, "resetting one token frees only it");
    assert_eq!(registry.count(0), COUNT_TWO);
    assert_eq!(registry.count(u64::MAX), COUNT_THREE);
    assert!(
        registry.record(TID_DIRTY).is_ok(),
        "the freed slot serves a new token"
    );
    assert_eq!(registry.count(TID_DIRTY), 1);
}

#[test]
// CEP:ID: CS-c91
// CEP:WHAT: Maps fatal verdicts to panic reasons (machine check, double fault, unsupported feature for the NMI and virtualization vectors, corrupt state for reserved and remaining fatal faults), packs the detail token layout (vector, verdict discriminant, nested flag, page-fault-present flag), fails closed for non-fatal verdicts, and pins the custom constructor.
// CEP:WHY: The crash recorder (design.md 17.2) consumes every fatal outcome through this mapping; a wrong reason or token field corrupts the crash record silently, and a delivery verdict reaching the recorder is a contract violation that must be recorded, not dropped.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the verdicts under test are derived from the policy or synthetic for the fail-closed arm.
// CEP:COST: offline; constant comparisons.
// CEP:EVIDENCE: cargo test -p civ-exn test_panic_record_mapping_and_detail.
fn test_panic_record_mapping_and_detail() {
    let policy = DeliveryPolicy;
    let machine_check = FaultContext::new(ExceptionClass::MACHINE_CHECK)
        .expect("machine-check vector constructs a context");
    let mc_verdict = policy.decide(&machine_check, Mode::Kernel, false);
    assert_eq!(mc_verdict, Verdict::NmiReserved);
    let mc_record = PanicRecord::for_fault(&machine_check, mc_verdict, true);
    assert_eq!(mc_record.reason(), PanicReason::MachineCheck);
    assert_eq!(
        mc_record.detail() & DETAIL_VECTOR_MASK,
        u64::from(ExceptionClass::MACHINE_CHECK)
    );
    assert!(
        mc_record.detail() & DETAIL_NESTED_BIT != 0,
        "nested flag packed"
    );
    let double_fault = FaultContext::new(ExceptionClass::DOUBLE_FAULT)
        .expect("double-fault vector constructs a context");
    let df_verdict = policy.decide(&double_fault, Mode::Kernel, true);
    assert_eq!(df_verdict, Verdict::FatalKernel);
    let df_record = PanicRecord::for_fault(&double_fault, df_verdict, true);
    assert_eq!(df_record.reason(), PanicReason::DoubleFault);
    assert_eq!(
        (df_record.detail() >> DETAIL_VERDICT_SHIFT) & FIELD_MASK,
        DETAIL_VERDICT_FATAL,
        "verdict discriminant packed"
    );
    let nmi = FaultContext::new(ExceptionClass::NMI).expect("NMI vector constructs a context");
    let nmi_record = PanicRecord::for_fault(&nmi, policy.decide(&nmi, Mode::User, false), false);
    assert_eq!(nmi_record.reason(), PanicReason::UnsupportedFeature);
    let vmm = FaultContext::new(ExceptionClass::VMM_COMMUNICATION)
        .expect("VMM-communication vector constructs a context");
    let vmm_record = PanicRecord::for_fault(&vmm, Verdict::FatalKernel, false);
    assert_eq!(vmm_record.reason(), PanicReason::UnsupportedFeature);
    let reserved = FaultContext::new(ExceptionClass::VECTOR_RESERVED_22)
        .expect("reserved vector constructs a context");
    let reserved_record = PanicRecord::for_fault(&reserved, Verdict::FatalKernel, false);
    assert_eq!(reserved_record.reason(), PanicReason::CorruptState);
    let gp = FaultContext::new(ExceptionClass::GENERAL_PROTECTION)
        .expect("general-protection vector constructs a context");
    let gp_record = PanicRecord::for_fault(&gp, Verdict::FatalKernel, false);
    assert_eq!(gp_record.reason(), PanicReason::CorruptState);
    let pf = FaultContext::new(ExceptionClass::PAGE_FAULT)
        .expect("page-fault vector constructs a context")
        .with_page_fault(PageFaultCodec::decode(WRITE_CODE))
        .expect("page-fault context accepts decoded information");
    let pf_record = PanicRecord::for_fault(&pf, Verdict::FatalKernel, false);
    assert!(
        pf_record.detail() & DETAIL_PAGE_FAULT_BIT != 0,
        "presence packed"
    );
    let delivery_record = PanicRecord::for_fault(&pf, Verdict::DeliverToUser, false);
    assert_eq!(
        delivery_record.reason(),
        PanicReason::CorruptState,
        "non-fatal verdicts fail closed"
    );
    let custom = PanicRecord::new(PanicReason::AssertionFailure, TID_DETAIL);
    assert_eq!(custom.reason(), PanicReason::AssertionFailure);
    assert_eq!(custom.detail(), TID_DETAIL);
    assert_eq!(
        PanicRecord::for_fault(&double_fault, df_verdict, true),
        PanicRecord::for_fault(&double_fault, df_verdict, true),
        "for_fault is deterministic"
    );
}
