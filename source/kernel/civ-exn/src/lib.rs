// CEP:FILE: source/kernel/civ-exn/src/lib.rs
// CEP:WHAT: Crate root for the CIV exception subsystem (design.md 3.7): module wiring for the architectural vector classification, the page-fault error-code codec, the delivery policy, the fault-storm counters, the panic reason records, the error taxonomy, and the Kani harnesses.
// CEP:WHY: Wires the classification, codec, policy, counters, and panic surfaces behind one no_std model crate so the kernel exception entry (design.md 3.1) depends on a single proof-backed unit with typed failures, and records at the crate boundary that the increment is a model: no IDT entry code, no IST/TSS stack switching (ticket CEP-113), no user-space delivery pipeline (ticket CEP-114), and no PKU/PKE error-code bits (ticket CEP-115).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-113
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: The x86-64 architecture facts encoded here (the fixed vector set 0..31, the fault/trap/abort classification, and the five page-fault error-code bits) follow Intel 64 and IA-32 Architectures Software Developer's Manual, Volume 3, Chapter 6, "Interrupts and Exceptions", with machine-check semantics per Volume 3, Chapter 15, "Machine-Check Architecture"; vectors 32..255 are external interrupts owned by the interrupt subsystem (design.md 3.6); thread tokens are opaque u64 values; the crate holds no exception frame state and no time source.
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-exn; cargo kani -p civ-exn per harness; entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem is the routing authority between the user delivery path and the kernel fatal path (design.md 3.7; CIV-REQ-009); every API treats vectors, error codes, and thread tokens as untrusted and fails closed.
//! CIV exception subsystem model (design.md 3.7).
//!
//! A no_std, allocation-free model of the exception routing decisions the
//! kernel must make before any handler code runs:
//!
//! 1. `ExceptionClass::classify` maps the delivered vector (u8, untrusted)
//!    to the architectural class (fault, trap, abort, interrupt, reserved)
//!    over a const table of the 32 fixed vectors, failing closed for every
//!    vector at or above `VECTOR_BOUND`.
//! 2. `PageFaultCodec` decodes the page-fault error code into typed bits
//!    (P, W/R, U/S, RSVD, I/D) and re-encodes it exactly; bits at and above
//!    bit 4 are model-unknown, masked on decode, and reported separately.
//! 3. `DeliveryPolicy::decide` routes one validated fault context, the
//!    faulting mode, and the nesting flag to exactly one verdict:
//!    `DeliverToUser` (process manager consumes), `FatalKernel` (panic
//!    handler and crash recorder consume), `NmiReserved` (fatal path
//!    through the NMI/machine-check entry), or `ContainedRetry`
//!    (documented-empty in v1: every kernel fault is fatal in this model).
//! 4. `ExceptionCounters` bounds the per-thread exception count at
//!    `EXCEPTION_LIMIT` over caller-provided backing; the `TooManyFaults`
//!    refusal models fault-storm termination, which the consumer (the
//!    process manager) performs.
//! 5. `PanicRecord::for_fault` converts fatal verdicts into the bounded
//!    (reason, detail token) record the crash recorder consumes
//!    (design.md 17.2).
//!
//! # Architecture model and citations
//!
//! The encoded architecture facts are model assumptions, not measurements:
//! the fixed vector assignments 0..31, the fault/trap/abort
//! classification, and the page-fault error-code bits 0..4 follow Intel 64
//! and IA-32 Architectures Software Developer's Manual, Volume 3, Chapter 6,
//! "Interrupts and Exceptions"; machine-check semantics additionally
//! follow Volume 3, Chapter 15, "Machine-Check Architecture". The debug
//! exception (vector 1) is architecturally fault-or-trap depending on the
//! trigger and is modeled as a trap with the refinement declared UNDEFINED.
//! The hypervisor-injection, VMM-communication, and security exceptions
//! (vectors 28..30) are classified per the table in `class.rs` with their
//! handler integration UNDEFINED at this increment.
//!
//! # Invariants
//!
//! 1. Classification totality: `classify` returns a class for every vector
//!    below `VECTOR_BOUND` and `ExnError::VectorOutOfRange` for every other
//!    u8 value, without panicking (Kani CS-b37).
//! 2. Codec exactness: for every u32 error code, `encode(&decode(code))`
//!    equals `code & MODELED_MASK`, and `unknown_bits(code)` equals the
//!    discarded bits; every one of the 32 modeled bit patterns decodes
//!    (Kani CS-b38).
//! 3. Policy totality and determinism: `decide` returns exactly one verdict
//!    for every (context, mode, nested) triple, the same verdict on repeat
//!    calls, and never panics; kernel-mode faults never return
//!    `DeliverToUser` (Kani CS-b39).
//! 4. No contained kernel fault: `ContainedRetry` is declared-empty in v1
//!    per design.md 17.3 (a failure is recoverable only when its recovery
//!    path is implemented and tested); no code path returns it.
//! 5. Counter bound: a per-thread count never exceeds `EXCEPTION_LIMIT`;
//!    the `TooManyFaults` and `RegistryFull` refusals leave the registry
//!    byte-identical (transactionality); `reset` frees the slot for any
//!    later token (Kani CS-b40).
//! 6. Panic record boundedness: `for_fault` is total over every (context,
//!    verdict, nested) triple, never panics, and the packed detail token
//!    carries exactly the vector, verdict discriminant, nested flag, and
//!    page-fault-present flag (Kani CS-b41).
//! 7. Fail-closed inputs: vectors at or above `VECTOR_BOUND`, page-fault
//!    information on a non-page-fault vector, mismatched counter backings,
//!    and unregistered resets are all typed refusals that construct or
//!    mutate nothing.
//! 8. No panic on any input: all arithmetic is guarded (the counter
//!    increment) or bit-level (the codec, the token packing); no slice is
//!    indexed without a preceding bounds check.
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 3.7 surfaces at the model level: the
//! page-fault handler's input contract (the error-code codec), the
//! general-protection and invalid-opcode handlers' classification, the
//! double-fault handler's routing (fatal, with the nested escalation
//! recorded in the panic token), stack-fault and floating-point
//! classification, machine-check routing to the fatal path, debug
//! classification, NMI routing to the fatal path, the user exception
//! delivery decision, and the kernel fatal-fault decision with its panic
//! reason mapping. UNDEFINED at this increment, declared here rather than
//! silently assumed: every instruction-level handler body (the model stops
//! at the routing decision), the IDT and its loading, the IST/TSS stack
//! switching that gives the double-fault, NMI, and machine-check entries
//! valid stacks (ticket CEP-113, design.md 1.1), the user-space delivery
//! pipeline (user frame construction, register context patching, signal
//! numbering; ticket CEP-114), demand paging and copy-on-write resolution
//! on the page-fault context (the page-fault dispatcher, design.md 4.2),
//! the page-fault error-code bits at and above bit 5 (protection-key and
//! enclave violations; ticket CEP-115), fault-storm termination itself (the
//! consumer terminates the process; this crate only refuses), and the NMI
//! subsystem beyond its fatal routing (design.md 3.7 NMI handling).
//!
//! # Integration points
//!
//! Depends on: nothing at this increment. Depended on by: the kernel
//! exception entry (design.md 3.1 kernel exception handling), which builds
//! the fault context from the hardware frame and consumes the verdict; the
//! process manager (design.md 3.2), which consumes `DeliverToUser` and
//! `ExnError::TooManyFaults` and owns the delivery counters' backing; the
//! kernel panic handler (design.md 17.1) and crash recorder (design.md
//! 17.2), which consume `FatalKernel`, `NmiReserved`, and `PanicRecord`.
//! Declared future dependency: the virtual memory manager (design.md 4.2)
//! for the page-fault dispatcher that consumes `PageFaultInfo` before any
//! delivery decision; the declaration is recorded here and in the package
//! manifest; no code depends on it.
//!
//! # Concurrency
//!
//! Every type is single-owner over caller-provided backing: the counter
//! registry borrows its backing pair exclusively, and the codec, policy,
//! and panic records are stateless value types. No type is Sync or Send
//! beyond its components' autotraits; the exception entry runs on one CPU
//! with interrupts disabled by the entry contract (design.md 3.1), and the
//! linearization point of every public method is its call: each method is
//! a pure function or a transactional mutation with no intermediate
//! observable states.
#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod class;
pub mod counters;
pub mod error;
pub mod page_fault;
pub mod panic;
pub mod policy;

#[cfg(kani)]
mod proofs;

pub use class::{Class, ExceptionClass, VECTOR_BOUND};
pub use counters::{ExceptionCounters, EXCEPTION_LIMIT};
pub use error::ExnError;
pub use page_fault::{
    PageFaultCodec, PageFaultInfo, BIT_ID, BIT_P, BIT_RSVD, BIT_U, BIT_W, MODELED_BIT_COUNT,
    MODELED_MASK,
};
pub use panic::{
    PanicReason, PanicRecord, DETAIL_NESTED_BIT, DETAIL_PAGE_FAULT_BIT, DETAIL_VECTOR_MASK,
    DETAIL_VERDICT_SHIFT,
};
pub use policy::{DeliveryPolicy, FaultContext, Mode, Verdict};
