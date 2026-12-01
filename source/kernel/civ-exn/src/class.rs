// CEP:FILE: source/kernel/civ-exn/src/class.rs
// CEP:WHAT: The x86-64 architectural exception classification: the 32 fixed vectors 0..31 as named constants with their fault/trap/abort/interrupt/reserved classes, and the total fail-closed classify function over the const classification table.
// CEP:WHY: design.md 3.7 names the exception handlers the kernel must route (page-fault, general-protection, invalid-opcode, double-fault, stack-fault, floating-point, machine-check, debug, NMI, user delivery, kernel fatal-fault); routing starts from one closed, panic-free classification of the vector the CPU delivered, so every downstream policy decision is a total function of untrusted vector input (CIV-REQ-009 fail-closed law).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: classify returns Err(ExnError::VectorOutOfRange) for every vector at or above VECTOR_BOUND; no panic path exists.
// CEP:ASSUMES: The vector set and classes are the architectural model of Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 3, Chapter 6, "Interrupts and Exceptions" (vector assignments and the fault/trap/abort classification; machine-check semantics additionally per Volume 3, Chapter 15, "Machine-Check Architecture"); vectors 32..255 are external interrupts, out of scope here; the debug exception (vector 1) is architecturally fault-or-trap depending on the trigger and is modeled as Trap with the trigger refinement declared UNDEFINED; the hypervisor-injection, VMM-communication, and security exceptions (vectors 28..30) carry the classes recorded in the table with their handler integration UNDEFINED at this increment.
// CEP:COST: O(1) per classify: one bounds comparison plus one table load.
// CEP:EVIDENCE: test_classify_total_and_boundary and test_vector_constants_pinned in source/kernel/civ-exn/tests/exn_tests.rs; Kani harness CS-b37 (classification totality).
// CEP:SECURITY: The classification is the routing authority's first decision over untrusted CPU state (design.md 3.7); every vector at or above 32 fails closed before any table access.

//! Architectural exception classification for the fixed vectors 0..31.

use crate::error::ExnError;

/// First vector outside the architectural exception set.
///
/// Vectors 0..31 are the architecturally assigned exceptions and reserved
/// entries; vectors 32..255 are external interrupts, which the interrupt
/// subsystem (design.md 3.6), not the exception subsystem, owns.
pub const VECTOR_BOUND: u8 = 32;

/// The classification of one architectural exception vector.
///
/// The classes are the architectural categories of Intel 64 and IA-32
/// Architectures Software Developer's Manual, Volume 3, Chapter 6,
/// "Interrupts and Exceptions": a fault is precise and restartable (the
/// saved instruction pointer addresses the faulting instruction), a trap is
/// precise and continues (the saved pointer addresses the following
/// instruction), an abort is imprecise or unrecoverable, and an interrupt is
/// asynchronous (not tied to an instruction). `Reserved` marks vectors the
/// architecture leaves unassigned: the model treats their delivery as a
/// corrupt state rather than a classifiable exception.
// CEP:WHAT: The closed class set of the architectural exception model.
// CEP:WHY: One closed enumeration makes the fault/trap/abort/interrupt/reserved distinction a typed value the delivery policy can match on exhaustively, satisfying the bounded-failure law.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The five-value class set covers every architectural entry in vectors 0..31, including the reserved entries; trigger-dependent refinements (fault-versus-trap for debug) are declared UNDEFINED and folded into the recorded class.
// CEP:COST: O(1) per comparison; Copy type with no drop glue.
// CEP:EVIDENCE: test_classify_total_and_boundary in tests/exn_tests.rs; Kani harness CS-b37.
// CEP:SECURITY: The class is the policy's delivery input; reserved entries never claim a deliverable class.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    /// Precise, restartable: the saved instruction pointer addresses the faulting instruction.
    Fault,
    /// Precise, continuing: the saved instruction pointer addresses the instruction after the trap.
    Trap,
    /// Imprecise or unrecoverable; the architectural state cannot be restarted.
    Abort,
    /// Asynchronous hardware event not tied to an instruction (non-maskable interrupt).
    Interrupt,
    /// Architecturally unassigned vector within 0..31; delivery indicates corrupt state.
    Reserved,
}

impl Class {
    /// True for the classes the user delivery path can receive (fault and
    /// trap); false for abort, interrupt, and reserved.
    // CEP:WHAT: Reports whether the class is deliverable to the user exception path.
    // CEP:WHY: The delivery policy and its proofs need one single-sourced predicate for the deliverable set instead of scattered class matches.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate over the five classes.
    // CEP:ASSUMES: The deliverable set is exactly fault and trap; aborts are unrecoverable, interrupts are asynchronous kernel events, reserved entries are corrupt state.
    // CEP:COST: O(1); one discriminant comparison.
    // CEP:EVIDENCE: exhaustive sweep in test_policy_total_sweep_no_contained_retry in tests/exn_tests.rs; Kani harness CS-b39.
    // CEP:SECURITY: Aborts and reserved vectors never pass the deliverable predicate, so the user path cannot receive them.
    pub fn is_deliverable(self) -> bool {
        matches!(self, Class::Fault | Class::Trap)
    }
}

/// The x86-64 architectural exception classification surface: the fixed
/// vector constants of vectors 0..31 and the total classify function.
///
/// The constants name every architecturally assigned vector plus the
/// reserved entries; `classify` maps any u8 to its class or fails closed
/// with [`ExnError::VectorOutOfRange`] for vectors at or above
/// [`VECTOR_BOUND`]. The model assumptions, including the citations to
/// Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 3,
/// Chapter 6, "Interrupts and Exceptions", are recorded in the module
/// header and the crate root.
// CEP:WHAT: The vector-constant namespace and classification entry point of the exception model.
// CEP:WHY: design.md 3.7 routes every handler from the delivered vector; one named constant per architectural vector plus one total classify function makes the routing vocabulary explicit and drift-resistant against magic vector numbers.
// CEP:STATUS: complete
// CEP:FAILURE: classify fails closed with VectorOutOfRange for vectors at or above VECTOR_BOUND; construction of the unit type cannot fail.
// CEP:ASSUMES: The vector assignments follow Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 3, Chapter 6, "Interrupts and Exceptions"; machine-check semantics additionally follow Volume 3, Chapter 15, "Machine-Check Architecture"; the table is a const array indexed directly by vector.
// CEP:COST: O(1) per classify call; the table is 32 enum words in read-only data.
// CEP:EVIDENCE: test_vector_constants_pinned and test_classify_total_and_boundary in tests/exn_tests.rs; Kani harness CS-b37.
// CEP:SECURITY: Untrusted vector values are bounds-checked before any table access; the fail-closed arm is the severity authority for vectors 32..255.
pub struct ExceptionClass;

impl ExceptionClass {
    /// Vector 0, divide error (#DE): fault; integer or floating-point divide by zero or overflow result.
    pub const DIVIDE_ERROR: u8 = 0;
    /// Vector 1, debug (#DB): modeled trap; architecturally fault-or-trap depending on the debug trigger.
    pub const DEBUG: u8 = 1;
    /// Vector 2, non-maskable interrupt (NMI): interrupt; asynchronous hardware event.
    pub const NMI: u8 = 2;
    /// Vector 3, breakpoint (#BP): trap; INT3 instruction execution.
    pub const BREAKPOINT: u8 = 3;
    /// Vector 4, overflow (#OF): trap; INTO instruction overflow.
    pub const OVERFLOW: u8 = 4;
    /// Vector 5, BOUND range exceeded (#BR): fault; BOUND instruction index out of array limits.
    pub const BOUND_RANGE: u8 = 5;
    /// Vector 6, invalid opcode (#UD): fault; undefined or reserved opcode execution.
    pub const INVALID_OPCODE: u8 = 6;
    /// Vector 7, device not available (#NM): fault; x87 or SIMD state use with the CR0 task-switched state unavailable.
    pub const DEVICE_NOT_AVAILABLE: u8 = 7;
    /// Vector 8, double fault (#DF): abort; second fault raised during handling of a first.
    pub const DOUBLE_FAULT: u8 = 8;
    /// Vector 9, coprocessor segment overrun: fault; legacy 80287 coprocessor operand out of segment limit.
    pub const COPROCESSOR_SEGMENT_OVERRUN: u8 = 9;
    /// Vector 10, invalid TSS (#TS): fault; task-state-segment inconsistency during a task switch.
    pub const INVALID_TSS: u8 = 10;
    /// Vector 11, segment not present (#NP): fault; segment descriptor present bit clear on access.
    pub const SEGMENT_NOT_PRESENT: u8 = 11;
    /// Vector 12, stack-segment fault (#SS): fault; stack limit or stack-segment canonicality violation.
    pub const STACK_FAULT: u8 = 12;
    /// Vector 13, general protection (#GP): fault; privilege, limit, or canonicality violation with no specific vector.
    pub const GENERAL_PROTECTION: u8 = 13;
    /// Vector 14, page fault (#PF): fault; translation or protection violation on a page access.
    pub const PAGE_FAULT: u8 = 14;
    /// Vector 15: architecturally reserved.
    pub const VECTOR_RESERVED_15: u8 = 15;
    /// Vector 16, x87 floating-point error (#MF): fault; unmasked x87 floating-point exception.
    pub const X87_FP: u8 = 16;
    /// Vector 17, alignment check (#AC): fault; unaligned data access with alignment checking enabled.
    pub const ALIGNMENT_CHECK: u8 = 17;
    /// Vector 18, machine check (#MC): abort; internal hardware or bus error reported by the machine-check architecture.
    pub const MACHINE_CHECK: u8 = 18;
    /// Vector 19, SIMD floating-point exception (#XM): fault; unmasked SIMD floating-point exception.
    pub const SIMD_FP: u8 = 19;
    /// Vector 20, virtualization exception (#VE): fault; EPT violation indirection by the virtualization layer.
    pub const VIRTUALIZATION: u8 = 20;
    /// Vector 21, control protection exception (#CP): fault; control-flow enforcement (shadow-stack or indirect-branch tracking) violation.
    pub const CONTROL_PROTECTION: u8 = 21;
    /// Vector 22: architecturally reserved.
    pub const VECTOR_RESERVED_22: u8 = 22;
    /// Vector 23: architecturally reserved.
    pub const VECTOR_RESERVED_23: u8 = 23;
    /// Vector 24: architecturally reserved.
    pub const VECTOR_RESERVED_24: u8 = 24;
    /// Vector 25: architecturally reserved.
    pub const VECTOR_RESERVED_25: u8 = 25;
    /// Vector 26: architecturally reserved.
    pub const VECTOR_RESERVED_26: u8 = 26;
    /// Vector 27: architecturally reserved.
    pub const VECTOR_RESERVED_27: u8 = 27;
    /// Vector 28, hypervisor injection (#HV): abort; hypervisor-forced event injection.
    pub const HV_INJECTION: u8 = 28;
    /// Vector 29, VMM communication (#VC): fault; VMM communication requirement (sensitive instruction under virtualization).
    pub const VMM_COMMUNICATION: u8 = 29;
    /// Vector 30, security exception (#SX): abort; security-sensitive event (virtualization or enclave state transition).
    pub const SECURITY: u8 = 30;
    /// Vector 31: architecturally reserved.
    pub const VECTOR_RESERVED_31: u8 = 31;

    /// The const classification table indexed by vector over 0..32.
    const VECTOR_CLASSES: [Class; VECTOR_BOUND as usize] = [
        Class::Fault,
        Class::Trap,
        Class::Interrupt,
        Class::Trap,
        Class::Trap,
        Class::Fault,
        Class::Fault,
        Class::Fault,
        Class::Abort,
        Class::Fault,
        Class::Fault,
        Class::Fault,
        Class::Fault,
        Class::Fault,
        Class::Fault,
        Class::Reserved,
        Class::Fault,
        Class::Fault,
        Class::Abort,
        Class::Fault,
        Class::Fault,
        Class::Fault,
        Class::Reserved,
        Class::Reserved,
        Class::Reserved,
        Class::Reserved,
        Class::Reserved,
        Class::Reserved,
        Class::Abort,
        Class::Fault,
        Class::Abort,
        Class::Reserved,
    ];

    /// Classifies an exception vector, total and panic-free over every u8.
    ///
    /// Vectors below [`VECTOR_BOUND`] return the class recorded in the const
    /// table; every other u8 value (the external-interrupt range and the
    /// wrap-around values) fails closed with [`ExnError::VectorOutOfRange`].
    // CEP:ID: CS-a101
    // CEP:WHAT: Maps any u8 vector to its architectural class or the fail-closed out-of-range error.
    // CEP:WHY: The kernel exception entry (design.md 3.1 kernel exception handling) receives an untrusted vector index; a total bounds-checked table lookup makes the classification panic-free and complete, the precondition every delivery-policy proof builds on (CIV-REQ-009).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(ExnError::VectorOutOfRange) for vectors at or above VECTOR_BOUND; no panic, no table access out of bounds.
    // CEP:ASSUMES: The vector set and classes follow Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 3, Chapter 6, "Interrupts and Exceptions"; machine-check abort semantics per Volume 3, Chapter 15, "Machine-Check Architecture"; debug (vector 1) is modeled Trap over its fault-or-trap architectural range.
    // CEP:COST: O(1): one bounds comparison, one const-table load.
    // CEP:EVIDENCE: test_classify_total_and_boundary in tests/exn_tests.rs; Kani harness CS-b37 (totality over every u8).
    // CEP:SECURITY: The bounds check precedes the table access, so no untrusted vector can index outside the 32-entry table.
    pub fn classify(vector: u8) -> Result<Class, ExnError> {
        let index = usize::from(vector);
        if index >= Self::VECTOR_CLASSES.len() {
            return Err(ExnError::VectorOutOfRange);
        }
        Ok(Self::VECTOR_CLASSES[index])
    }
}
