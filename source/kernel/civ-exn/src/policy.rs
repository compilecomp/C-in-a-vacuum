// CEP:FILE: source/kernel/civ-exn/src/policy.rs
// CEP:WHAT: The exception delivery decision model: the faulting mode enumeration, the closed verdict set (DeliverToUser, FatalKernel, ContainedRetry, NmiReserved), the validated fault context carrying the vector and optional decoded page-fault information, and the total deterministic DeliveryPolicy::decide function with each verdict's downstream consumer obligation.
// CEP:WHY: design.md 3.7 separates kernel exception handling, kernel fatal-fault handling, NMI/machine-check handling, and user exception delivery into distinct components; one closed, total, deterministic decision function over (class, mode, nested, fault context) makes the routing between those components explicit, single-sourced, and provable (CIV-REQ-009 fail-closed; design.md 17.1 failure classes), so no verdict is silently defaulted and no kernel fault reaches the user path.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: decide is total over every FaultContext, mode, and nested flag: it always returns exactly one verdict and never panics; FaultContext::new fails closed with VectorOutOfRange for vectors at or above VECTOR_BOUND, and with_page_fault fails closed with InvalidContext when the vector is not the page-fault vector.
// CEP:ASSUMES: The class input is derived inside decide from the context vector through ExceptionClass::classify, so the policy tuple (class, mode, nested, fault context) is single-sourced and cannot disagree with the vector; the mode and the page-fault U/S bit arrive from the same hardware frame and are consistent by the frame-builder contract, which this model does not police (the mismatch is a caller contract violation declared here, not detected here); the page-fault bits are delivery payload and never change the verdict in this model; NMI and machine check route to the fatal NmiReserved path because no NMI subsystem exists at this increment (design.md 3.7 NMI handling is UNDEFINED); every kernel-mode fault and every nested delivery attempt is fatal (ContainedRetry is the documented-empty verdict per design.md 17.3: a failure must not be declared recoverable unless the recovery path is implemented and tested).
// CEP:COST: O(1) per decide: one classify (bounds check plus table load) plus at most five comparisons.
// CEP:EVIDENCE: test_policy_user_delivery_paths, test_policy_fatal_and_reserved_paths, and test_policy_total_sweep_no_contained_retry in source/kernel/civ-exn/tests/exn_tests.rs; Kani harness CS-b39 (determinism, totality, kernel never delivers).
// CEP:SECURITY: The verdict is the routing authority between the user path and the kernel fatal path; untrusted vectors fail closed at context construction and again inside decide, so no out-of-range vector can reach either consumer.

//! Exception delivery policy.

use crate::class::{Class, ExceptionClass, VECTOR_BOUND};
use crate::error::ExnError;
use crate::page_fault::PageFaultInfo;

/// The privilege mode the exception originated from.
// CEP:WHAT: The faulting-mode enumeration (kernel or user).
// CEP:WHY: design.md 3.1 separates kernel exception handling from user exception delivery; the mode is the policy's first routing input and must be a closed two-value type, not a boolean at call sites.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The mode is the hardware privilege level at fault time, recorded in the frame by the entry code (design.md 3.1 kernel mode transitions); it agrees with the page-fault U/S bit by the frame-builder contract.
// CEP:COST: O(1) comparisons; Copy type with no drop glue.
// CEP:EVIDENCE: exhaustive mode sweep in test_policy_total_sweep_no_contained_retry in tests/exn_tests.rs; Kani harness CS-b39.
// CEP:SECURITY: Kernel-mode faults never reach the user delivery path regardless of any other input (Kani CS-b39).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    /// The exception originated in kernel privilege (supervisor) mode.
    Kernel,
    /// The exception originated in user privilege mode.
    User,
}

/// The policy verdict: which downstream path consumes this exception.
///
/// Each verdict names one downstream obligation:
/// `DeliverToUser` is consumed by the process manager (design.md 3.2) and
/// the user exception delivery path (design.md 3.7), which constructs the
/// user frame and resets the thread's exception counter on success;
/// `FatalKernel` is consumed by the kernel panic handler (design.md 17.1),
/// which halts, and by the crash recorder (design.md 17.2) through
/// `PanicRecord`; `NmiReserved` is consumed by the same fatal path through
/// the NMI and machine-check entry frames; `ContainedRetry` is the
/// documented-empty verdict: no kernel fault is contained in this model, so
/// no consumer exists for it at this increment.
// CEP:WHAT: The closed verdict set of the delivery policy.
// CEP:WHY: design.md 3.7 and 17.1 name the consuming components; a closed verdict enumeration makes each routing decision a typed value with an explicit downstream obligation instead of an integer code with undocumented consumers.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The four-verdict set covers every modeled routing decision; ContainedRetry is declared-empty per design.md 17.3 (no contained kernel fault exists in v1, so no recovery path may be claimed).
// CEP:COST: O(1) comparisons; Copy type with no drop glue.
// CEP:EVIDENCE: test_policy_total_sweep_no_contained_retry in tests/exn_tests.rs; Kani harness CS-b39.
// CEP:SECURITY: The verdict set is closed; new routing decisions require a new variant plus a registry update (design.md 0.3 completeness rule).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// Deliver to the faulting user thread through the user exception delivery path (process manager consumes).
    DeliverToUser,
    /// Route to the kernel panic handler (design.md 17.1) and crash recorder (design.md 17.2).
    FatalKernel,
    /// Contain the fault and retry the faulting kernel instruction; declared-empty in v1 (no consumer).
    ContainedRetry,
    /// Route the non-maskable-interrupt or machine-check event to the fatal path through its own entry frame.
    NmiReserved,
}

impl Verdict {
    /// True for the two verdicts whose downstream consumer is the kernel
    /// fatal path (panic handler, design.md 17.1, and crash recorder,
    /// design.md 17.2).
    // CEP:WHAT: Reports whether the verdict routes to the kernel fatal path.
    // CEP:WHY: The panic record builder (crate::panic) and its proofs need one predicate separating the fatal verdicts from the delivery verdicts instead of repeated matches.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate over the four verdicts.
    // CEP:ASSUMES: The fatal set is exactly FatalKernel and NmiReserved.
    // CEP:COST: O(1); discriminant comparisons.
    // CEP:EVIDENCE: fatal-path assertions in test_panic_record_mapping_and_detail in tests/exn_tests.rs; Kani harness CS-b41.
    // CEP:SECURITY: Mislabeling a delivery verdict as fatal, or the reverse, is the routing hazard this predicate exists to make explicit.
    pub fn is_fatal(&self) -> bool {
        matches!(self, Verdict::FatalKernel | Verdict::NmiReserved)
    }
}

/// The validated exception context a policy decision consumes: the
/// architectural vector and, for the page-fault vector, the decoded
/// page-fault error code.
///
/// Construction validates the vector against the architectural 0..32 set
/// (fail closed with [`ExnError::VectorOutOfRange`] otherwise) and accepts
/// page-fault information only on the page-fault vector (fail closed with
/// [`ExnError::InvalidContext`] otherwise). The class input of the policy
/// is derived from the stored vector, never stored separately.
// CEP:WHAT: The validated fault context (vector plus optional decoded page-fault information).
// CEP:WHY: The policy input tuple (class, mode, nested, fault context) must be internally consistent; validating at construction removes the class-vector disagreement failure mode and keeps every downstream decision a function of one stored vector.
// CEP:STATUS: complete
// CEP:FAILURE: VectorOutOfRange for out-of-range vectors; InvalidContext for page-fault information on a non-page-fault vector; both refusals construct nothing.
// CEP:ASSUMES: The vector arrives from the hardware frame and is untrusted; the page-fault information, when present, is the decoded error code of the same fault.
// CEP:COST: O(1) construction: one classify and one vector comparison.
// CEP:EVIDENCE: test_fault_context_fail_closed in tests/exn_tests.rs; Kani harness CS-b39.
// CEP:SECURITY: Both constructors fail closed before storing anything; no invalid context can reach the policy.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct FaultContext {
    /// The architectural exception vector, validated below VECTOR_BOUND.
    vector: u8,
    /// The decoded page-fault error code, present only for the page-fault vector.
    page_fault: Option<PageFaultInfo>,
}

impl FaultContext {
    /// Constructs a fault context for one architectural vector.
    ///
    /// Fails closed with [`ExnError::VectorOutOfRange`] for vectors at or
    /// above [`VECTOR_BOUND`].
    // CEP:ID: CS-a105
    // CEP:WHAT: Validates the vector and constructs the fault context without page-fault information.
    // CEP:WHY: The kernel exception entry (design.md 3.1) builds the context from the raw frame before any routing decision; validating the vector at construction makes every later decision panic-free and fail-closed by type.
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(ExnError::VectorOutOfRange) for vectors at or above VECTOR_BOUND; Ok otherwise.
    // CEP:ASSUMES: The vector is untrusted frame data; the page-fault field starts empty for every vector, including the page-fault vector.
    // CEP:COST: O(1): one bounds comparison.
    // CEP:EVIDENCE: test_fault_context_fail_closed in tests/exn_tests.rs; Kani harness CS-b39.
    // CEP:SECURITY: The bounds check precedes any stored state; the refusal constructs nothing.
    pub fn new(vector: u8) -> Result<FaultContext, ExnError> {
        let index = usize::from(vector);
        if index >= usize::from(VECTOR_BOUND) {
            return Err(ExnError::VectorOutOfRange);
        }
        Ok(FaultContext {
            vector,
            page_fault: None,
        })
    }

    /// Attaches decoded page-fault information to the context.
    ///
    /// Fails closed with [`ExnError::InvalidContext`] unless the stored
    /// vector is the page-fault vector.
    // CEP:WHAT: Attaches page-fault information to a page-fault-vector context, consuming the builder.
    // CEP:WHY: The page-fault handler (design.md 3.7) is the only entry with an error code to attach; gating the attachment on the vector keeps the context internally consistent and the misuse a typed failure.
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(ExnError::InvalidContext) on any vector other than PAGE_FAULT; Ok carries the completed context otherwise.
    // CEP:ASSUMES: The caller decoded the error code with the page-fault codec before attaching it.
    // CEP:COST: O(1): one vector comparison.
    // CEP:EVIDENCE: test_fault_context_fail_closed in tests/exn_tests.rs.
    // CEP:SECURITY: A contradictory context (error code without the page-fault vector) fails closed and constructs nothing.
    pub fn with_page_fault(self, info: PageFaultInfo) -> Result<FaultContext, ExnError> {
        if self.vector != ExceptionClass::PAGE_FAULT {
            return Err(ExnError::InvalidContext);
        }
        Ok(FaultContext {
            vector: self.vector,
            page_fault: Some(info),
        })
    }

    /// The validated architectural vector of this context.
    // CEP:WHAT: Reports the stored vector.
    // CEP:WHY: The panic record (crate::panic) packs the vector into the detail token; the accessor is the read-only view.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The stored vector passed construction validation.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: vector assertions in test_panic_record_mapping_and_detail in tests/exn_tests.rs.
    // CEP:SECURITY: Read-only view of validated state.
    pub fn vector(&self) -> u8 {
        self.vector
    }

    /// The decoded page-fault error code, or None on any other vector.
    // CEP:WHAT: Reports the attached page-fault information.
    // CEP:WHY: The delivery consumer (process manager, design.md 3.2) reads the decoded bits to choose the delivered signal content; the accessor is the read-only view.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor returning None when no information is attached.
    // CEP:ASSUMES: Presence implies the vector is PAGE_FAULT.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: accessor assertions in test_fault_context_fail_closed in tests/exn_tests.rs.
    // CEP:SECURITY: Read-only view of validated state.
    pub fn page_fault(&self) -> Option<PageFaultInfo> {
        self.page_fault
    }
}

/// The exception delivery policy: the total, deterministic decision over
/// (class, mode, nested, fault context).
///
/// The decision rules, in evaluation order:
/// 1. Vectors `NMI` and `MACHINE_CHECK` return [`Verdict::NmiReserved`]
///    in every mode: both route to the fatal path through their own entry
///    frames (no NMI subsystem exists at this increment, design.md 3.7).
/// 2. Every remaining vector whose class is `Reserved` returns
///    [`Verdict::FatalKernel`]: an architecturally unassigned vector
///    firing indicates corrupt state in either mode.
/// 3. Every remaining abort class returns [`Verdict::FatalKernel`]:
///    aborts are unrecoverable; the double fault is the design.md 17.1
///    instance, and a nested double fault is the panic escalation the
///    panic record carries in its detail token.
/// 4. A nested fault or trap (delivered while already handling an
///    exception) returns [`Verdict::FatalKernel`]: no reentrant delivery
///    path exists at this increment (ticket CEP-114).
/// 5. A kernel-mode fault or trap returns [`Verdict::FatalKernel`]: every
///    kernel fault is fatal in this model; [`Verdict::ContainedRetry`] is
///    the documented-empty verdict (design.md 17.3).
/// 6. The only remaining combination, a user-mode fault or trap that is
///    not nested, returns [`Verdict::DeliverToUser`].
// CEP:WHAT: The stateless delivery policy and its decision function.
// CEP:WHY: design.md 3.7 separates user delivery, kernel fatal-fault handling, and NMI/machine-check handling; one ordered rule set in one total function makes the routing deterministic, single-sourced, and mechanically checkable (Kani CS-b39) instead of scattered across handlers.
// CEP:STATUS: complete
// CEP:FAILURE: decide never fails and never panics; the out-of-range guard inside decide fails closed to FatalKernel for contexts that bypassed the validated constructor (an in-crate construction defect), documented as unreachable through the public API.
// CEP:ASSUMES: The class is derived from the context vector inside decide (single-sourced with ExceptionClass::classify); the page-fault bits never change the verdict (delivery payload only); NMI and machine check are fatal by the UNDEFINED NMI subsystem; no contained kernel fault exists in v1.
// CEP:COST: O(1) per decision: one classify plus at most five comparisons.
// CEP:EVIDENCE: test_policy_user_delivery_paths, test_policy_fatal_and_reserved_paths, and test_policy_total_sweep_no_contained_retry in tests/exn_tests.rs; Kani harness CS-b39.
// CEP:SECURITY: Kernel-mode faults never return DeliverToUser (Kani CS-b39); user-mode aborts and reserved vectors never return DeliverToUser; every fail-closed arm routes to the fatal path, never to the user path.
pub struct DeliveryPolicy;

impl DeliveryPolicy {
    /// Decides the delivery verdict for one exception context.
    ///
    /// Deterministic and total: the same (context, mode, nested) triple
    /// always yields the same single verdict, and no input panics.
    // CEP:ID: CS-a104
    // CEP:WHAT: Computes the delivery verdict for (class, mode, nested, fault context), total and deterministic.
    // CEP:WHY: The kernel exception entry (design.md 3.1 kernel exception handling) must route every exception exactly once; a total deterministic decision with a fail-closed default removes the undefined-routing failure class (CIV-REQ-009) and is the property Kani CS-b39 discharges.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every FaultContext, Mode, and nested flag. An out-of-range vector that bypassed the validated constructor returns FatalKernel (fail closed).
    // CEP:ASSUMES: Class derived from the context vector inside the function; NMI and machine check checked by vector before class; abort and reserved classes fatal in both modes; nested and kernel-mode faults fatal; only user-mode non-nested faults and traps deliver.
    // CEP:COST: O(1): one classify plus at most five comparisons.
    // CEP:EVIDENCE: test_policy_total_sweep_no_contained_retry in tests/exn_tests.rs; Kani harness CS-b39 (determinism, totality, kernel never delivers).
    // CEP:SECURITY: The fail-closed default is the fatal path; the user path is reachable only through the complete rule chain.
    pub fn decide(&self, context: &FaultContext, mode: Mode, nested: bool) -> Verdict {
        let class = match ExceptionClass::classify(context.vector) {
            Ok(recorded) => recorded,
            Err(_) => return Verdict::FatalKernel,
        };
        if context.vector == ExceptionClass::NMI || context.vector == ExceptionClass::MACHINE_CHECK
        {
            return Verdict::NmiReserved;
        }
        if class == Class::Reserved {
            return Verdict::FatalKernel;
        }
        if class == Class::Abort {
            return Verdict::FatalKernel;
        }
        if nested {
            return Verdict::FatalKernel;
        }
        if mode == Mode::Kernel {
            return Verdict::FatalKernel;
        }
        Verdict::DeliverToUser
    }
}
