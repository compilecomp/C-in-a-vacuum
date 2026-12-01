// CEP:FILE: source/kernel/civ-exn/src/panic.rs
// CEP:WHAT: The kernel panic reason codes and the bounded panic record: the five-reason PanicReason enumeration (design.md 17.1 subset), the fixed-size (reason, detail token) record with its public token-layout constants, and the total for_fault mapping that converts fatal policy verdicts into the record the crash recorder consumes.
// CEP:WHY: design.md 17.2 makes the crash recorder the recovery component that consumes kernel fatal-fault outcomes, and design.md 17.1 defines the failure classes the reasons must name; a closed reason set plus one total, deterministic mapping from (context, verdict, nested) to a bounded record gives the recorder a typed, allocation-free, panic-free input instead of ad-hoc strings (CIV-REQ-009; design.md 17.2 crash recorder integration point).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: for_fault is total over every context, verdict, and nested flag and never panics; a non-fatal verdict passed to for_fault fails closed to a CorruptState record (the recorder observed a contract violation: delivery verdicts never reach it) rather than dropping the event.
// CEP:ASSUMES: The reason set is the design.md 17.1 subset the model can distinguish (assertion failure, double fault, machine check, unsupported feature, corrupt state); the NMI fatal path records UnsupportedFeature because no NMI subsystem exists at this increment and the reason set has no NMI member; the detail token layout is a model ABI: bits 0..7 the vector, bits 8..15 the verdict discriminant, bit 16 the nested flag, bit 17 the page-fault-present flag, bits 18..63 zero; the detail token is a diagnostic value, not a pointer and not a secret.
// CEP:COST: O(1) per record: one verdict check, one reason mapping (constant comparisons), and four OR operations for the token.
// CEP:EVIDENCE: test_panic_record_mapping_and_detail in source/kernel/civ-exn/tests/exn_tests.rs; Kani harness CS-b41 (mapping totality and token layout over symbolic inputs).
// CEP:SECURITY: The record is the crash recorder's input (design.md 17.2); no untrusted pointer or raw frame is stored, only the bounded reason and the packed token, so a corrupted record cannot steer the recorder into memory.

//! Kernel panic reasons and the bounded panic record.

use crate::class::{Class, ExceptionClass};
use crate::policy::{FaultContext, Verdict};

/// Shift of the verdict discriminant field in the panic detail token.
pub const DETAIL_VERDICT_SHIFT: u32 = 8;
/// Bit of the nested flag in the panic detail token.
pub const DETAIL_NESTED_BIT: u64 = 1 << 16;
/// Bit of the page-fault-present flag in the panic detail token.
pub const DETAIL_PAGE_FAULT_BIT: u64 = 1 << 17;
/// Mask of the vector field (bits 0..7) in the panic detail token.
pub const DETAIL_VECTOR_MASK: u64 = 0xff;
/// Verdict discriminant for DeliverToUser in the panic detail token.
pub const DETAIL_VERDICT_DELIVER: u64 = 0;
/// Verdict discriminant for FatalKernel in the panic detail token.
pub const DETAIL_VERDICT_FATAL: u64 = 1;
/// Verdict discriminant for ContainedRetry in the panic detail token.
pub const DETAIL_VERDICT_RETRY: u64 = 2;
/// Verdict discriminant for NmiReserved in the panic detail token.
pub const DETAIL_VERDICT_NMI: u64 = 3;

/// The kernel panic reason codes (design.md 17.1 subset).
///
/// The model distinguishes the five reasons its data supports: a failed
/// kernel assertion, the double fault, the machine check, a feature the
/// kernel does not support, and state the kernel cannot trust. The mapping
/// from a fatal verdict to a reason is recorded in
/// [`PanicRecord::for_fault`].
// CEP:WHAT: The closed panic reason enumeration.
// CEP:WHY: design.md 17.1 names the kernel panic class and its causes; a closed reason set makes every panic nameable and every crash-record entry classifiable by the recorder (design.md 17.2) without free-text parsing.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The five-reason set is the design.md 17.1 subset distinguishable from the modeled data (vector, class, verdict, nested flag); richer reasons (ECC detail, driver identity) need the components that own them.
// CEP:COST: O(1) comparisons; Copy type with no drop glue.
// CEP:EVIDENCE: reason assertions in test_panic_record_mapping_and_detail in tests/exn_tests.rs; Kani harness CS-b41.
// CEP:SECURITY: Reasons are discriminants; no data is embedded in them.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum PanicReason {
    /// A kernel assertion failed (the assertion framework recorded the site).
    AssertionFailure,
    /// The double fault abort (vector 8) reached the fatal path.
    DoubleFault,
    /// The machine check abort (vector 18) reached the fatal path.
    MachineCheck,
    /// A feature or entry the kernel does not support was required.
    UnsupportedFeature,
    /// Kernel or hardware state the fatal path cannot trust.
    CorruptState,
}

/// A bounded kernel panic record: one reason and one packed detail token.
///
/// The detail token layout is a model ABI: bits 0..7 carry the exception
/// vector, bits 8..15 the policy verdict discriminant, bit 16 the nested
/// flag, bit 17 the page-fault-present flag, and bits 18..63 are zero.
/// `PanicRecord::new` accepts any caller-supplied u64 (for example the
/// faulting instruction pointer) in place of the packed token.
// CEP:WHAT: The fixed-size panic record the crash recorder consumes.
// CEP:WHY: design.md 17.2 crash recorder needs a bounded, allocation-free record for every fatal outcome; a (reason, u64) pair is the smallest record that carries the class and one diagnostic word without pointers or variable-length data.
// CEP:STATUS: complete
// CEP:FAILURE: none; construction and accessors are total; for_fault fails closed to CorruptState for non-fatal verdicts rather than dropping the event.
// CEP:ASSUMES: The detail token layout is the model ABI declared above; callers passing a custom token own its interpretation.
// CEP:COST: O(1); Copy type of one discriminant and one u64.
// CEP:EVIDENCE: token layout assertions in test_panic_record_mapping_and_detail in tests/exn_tests.rs; Kani harness CS-b41.
// CEP:SECURITY: No pointer, no unbounded data, no secret: the record cannot leak memory contents into the crash dump beyond the packed token.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PanicRecord {
    /// The panic reason.
    reason: PanicReason,
    /// The packed detail token or the caller-supplied diagnostic word.
    detail: u64,
}

impl PanicRecord {
    /// Constructs a record from an explicit reason and detail token.
    // CEP:WHAT: Builds a record from caller-supplied reason and detail token.
    // CEP:WHY: The kernel assertion framework (design.md 3.1 kernel assertions) and the panic handler record their own diagnostics (for example the faulting instruction pointer) instead of the packed exception token.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total constructor.
    // CEP:ASSUMES: The caller owns the detail token interpretation.
    // CEP:COST: O(1); two copies.
    // CEP:EVIDENCE: constructor assertions in test_panic_record_mapping_and_detail in tests/exn_tests.rs.
    // CEP:SECURITY: The detail value is uninterpreted here; the recorder must not treat it as a pointer.
    pub fn new(reason: PanicReason, detail: u64) -> PanicRecord {
        PanicRecord { reason, detail }
    }

    /// The panic reason of this record.
    // CEP:WHAT: Reports the reason.
    // CEP:WHY: The crash recorder classifies the dump by reason (design.md 17.2).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: reason assertions in test_panic_record_mapping_and_detail in tests/exn_tests.rs.
    // CEP:SECURITY: Read-only view.
    pub fn reason(&self) -> PanicReason {
        self.reason
    }

    /// The detail token of this record.
    // CEP:WHAT: Reports the detail token.
    // CEP:WHY: The crash recorder persists the diagnostic word into the dump (design.md 17.2).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The token is a diagnostic value, not a pointer.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: token layout assertions in test_panic_record_mapping_and_detail in tests/exn_tests.rs.
    // CEP:SECURITY: Read-only view.
    pub fn detail(&self) -> u64 {
        self.detail
    }

    /// Builds the record for a fatal policy outcome: the crash-recorder
    /// integration point for [`Verdict::FatalKernel`] and
    /// [`Verdict::NmiReserved`].
    ///
    /// The reason mapping, in evaluation order: the double-fault vector
    /// records `DoubleFault`; the machine-check vector records
    /// `MachineCheck`; the NMI vector records `UnsupportedFeature` (no NMI
    /// subsystem exists at this increment, and the reason set has no NMI
    /// member); the hypervisor-injection, VMM-communication, and security
    /// vectors record `UnsupportedFeature` (their handler integration is
    /// UNDEFINED); the reserved-class vectors record `CorruptState`; every
    /// other fatal-path fault or trap records `CorruptState` (the modeled
    /// data does not distinguish a kernel bug from a hardware fault, so the
    /// recorder labels the state corrupt and carries the vector in the
    /// token). A non-fatal verdict records `CorruptState`: delivery
    /// verdicts never reach the recorder, so observing one is a contract
    /// violation recorded rather than dropped.
    // CEP:ID: CS-a108
    // CEP:WHAT: Maps one (context, verdict, nested) fatal outcome to its panic record with the packed detail token.
    // CEP:WHY: design.md 17.2 makes the crash recorder the consumer of fatal outcomes; one total mapping with a declared table keeps every panic nameable and the recorder free of classification logic, and the fail-closed non-fatal arm keeps the contract violation observable.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every context, verdict, and nested flag. The out-of-range guard fails closed to a CorruptState record for contexts that bypassed the validated constructor.
    // CEP:ASSUMES: The five-reason design.md 17.1 subset; NMI maps to UnsupportedFeature because the reason set has no NMI member and the NMI subsystem is UNDEFINED; the token layout is the model ABI (bits 0..7 vector, 8..15 verdict, 16 nested, 17 page-fault present).
    // CEP:COST: O(1): at most eight comparisons and four OR operations.
    // CEP:EVIDENCE: test_panic_record_mapping_and_detail in tests/exn_tests.rs; Kani harness CS-b41 (totality and token layout over symbolic inputs).
    // CEP:SECURITY: The fail-closed arm records the misuse; no verdict is silently converted into a delivered outcome.
    pub fn for_fault(context: &FaultContext, verdict: Verdict, nested: bool) -> PanicRecord {
        let reason = Self::reason_for(context, verdict);
        let mut detail = u64::from(context.vector());
        detail |= Self::verdict_code(verdict) << DETAIL_VERDICT_SHIFT;
        if nested {
            detail |= DETAIL_NESTED_BIT;
        }
        if context.page_fault().is_some() {
            detail |= DETAIL_PAGE_FAULT_BIT;
        }
        PanicRecord { reason, detail }
    }

    /// Maps one fatal outcome to its panic reason.
    // CEP:WHAT: Applies the declared reason table to one (context, verdict) pair.
    // CEP:WHY: The table is the classification authority between the policy verdict and the design.md 17.1 reason set; isolating it keeps for_fault and its proofs single-sourced.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total mapping; out-of-range vectors fail closed to CorruptState.
    // CEP:ASSUMES: The table order and members are the documented mapping; non-fatal verdicts are contract violations recorded as CorruptState.
    // CEP:COST: O(1): at most eight comparisons.
    // CEP:EVIDENCE: reason assertions in test_panic_record_mapping_and_detail in tests/exn_tests.rs; Kani harness CS-b41.
    // CEP:SECURITY: Fail-closed default: unknown combinations are CorruptState, never a delivery outcome.
    fn reason_for(context: &FaultContext, verdict: Verdict) -> PanicReason {
        if !verdict.is_fatal() {
            return PanicReason::CorruptState;
        }
        match ExceptionClass::classify(context.vector()) {
            Err(_) => PanicReason::CorruptState,
            Ok(class) => Self::reason_for_class(context.vector(), class),
        }
    }

    /// Maps a classified in-range vector to its panic reason.
    // CEP:WHAT: Refines the reason table for validated vectors by vector and class.
    // CEP:WHY: The named vectors (double fault, machine check, NMI, the virtualization triple) and the reserved class need per-vector reasons; the remaining fatal faults collapse to CorruptState by the documented argument.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every in-range vector.
    // CEP:ASSUMES: The vector is in range (the caller classified it); the class matches the const table.
    // CEP:COST: O(1): at most six comparisons.
    // CEP:EVIDENCE: reason assertions in test_panic_record_mapping_and_detail in tests/exn_tests.rs.
    // CEP:SECURITY: Fail-closed default: CorruptState.
    fn reason_for_class(vector: u8, class: Class) -> PanicReason {
        if vector == ExceptionClass::DOUBLE_FAULT {
            return PanicReason::DoubleFault;
        }
        if vector == ExceptionClass::MACHINE_CHECK {
            return PanicReason::MachineCheck;
        }
        if vector == ExceptionClass::NMI {
            return PanicReason::UnsupportedFeature;
        }
        if vector == ExceptionClass::HV_INJECTION
            || vector == ExceptionClass::VMM_COMMUNICATION
            || vector == ExceptionClass::SECURITY
        {
            return PanicReason::UnsupportedFeature;
        }
        if class == Class::Reserved {
            return PanicReason::CorruptState;
        }
        PanicReason::CorruptState
    }

    /// The verdict discriminant packed into the detail token.
    // CEP:WHAT: Encodes one verdict as its token discriminant.
    // CEP:WHY: The token's verdict field lets the recorder distinguish which fatal path produced the record after the verdict value itself is gone; the mapping must be injective and stable across the closed verdict set.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the four verdicts.
    // CEP:ASSUMES: The discriminant assignment (0..3 in declaration order) is the model ABI; reordering the verdict enumeration changes the token ABI and requires a registry update.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: token layout assertions in test_panic_record_mapping_and_detail in tests/exn_tests.rs; Kani harness CS-b41.
    // CEP:SECURITY: The discriminant is a diagnostic, not an authority: no control flow keys off it.
    fn verdict_code(verdict: Verdict) -> u64 {
        match verdict {
            Verdict::DeliverToUser => DETAIL_VERDICT_DELIVER,
            Verdict::FatalKernel => DETAIL_VERDICT_FATAL,
            Verdict::ContainedRetry => DETAIL_VERDICT_RETRY,
            Verdict::NmiReserved => DETAIL_VERDICT_NMI,
        }
    }
}
