// CEP:FILE: source/kernel/civ-proc/src/lib.rs
// CEP:WHAT: Crate root for the CIV process manager (design.md 3.2).
// CEP:WHY: Wires the lifecycle state machine, the process table, and the error taxonomy behind one no_std surface so the kernel's process boundary depends on a single proof-backed unit with typed failures, and the handle-salt isolation gives capability transfer a per-process domain (ticket CIV-3 scope).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CIV-3
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: One table instance per backing store at a time; enforced by the borrow checker through the &mut [ProcEntry] backing store. Process identifiers are opaque u64 values; holders cannot inspect slot internals beyond the API.
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-proc; cargo kani -p civ-proc; entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem is the process boundary of the authority model (design.md 3.2, 9.1; threat model TM-3); every API treats process identifiers and raw handle values as untrusted and fails closed.
//! CIV process manager.
//!
//! A fixed-capacity process table over a caller-provided backing store. Each
//! slot holds the lifecycle state, credentials, exit status, generation
//! counter, and handle salt of one process. A process identifier packs a slot
//! index and a generation; the generation makes stale or forged identifiers
//! fail closed at resolution time.
//!
//! # Invariants
//!
//! 1. Legal transitions only: every state change goes through
//!    `ProcessState::can_transition`; an illegal transition is refused with
//!    `ProcError::IllegalTransition` and leaves state unchanged.
//! 2. Fail closed: `lookup`, `transition`, `exit`, `destroy`,
//!    `export_handle`, and `import_handle` accept exactly the identifiers
//!    whose slot index is in range, the slot is allocated, and the
//!    generation matches; every other u64 value is rejected with a typed
//!    error.
//! 3. Destroy closes access: after `destroy` succeeds, the same identifier
//!    never resolves again (the generation has advanced past it). Residual:
//!    after 2^32 destroys of one slot the u32 generation wraps, so a
//!    pre-wrap identifier with generation 0 can alias the slot (recorded in
//!    threat model TM-3, not silently assumed).
//! 4. Salt isolation: a handle exported under one live process's salt
//!    decodes under another live process's salt to a different handle value
//!    whenever the salts differ; a zero salt is rejected at creation because
//!    it would disable isolation (export would be the identity).
//! 5. Free-list integrity: the intrusive free list covers exactly the
//!    unallocated slots, each exactly once.
//! 6. No panic on any input: all index arithmetic is bounds-checked, all
//!    identifier arithmetic is total over u64.
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 3.2 surfaces: process object, process identifier
//! allocator, creation, destruction, termination, suspension, resumption,
//! credentials, exit status, and the process capability-salt table.
//! UNDEFINED at this increment, declared here rather than silently
//! assumed: process address-space ownership (needs the virtual memory
//! manager, design.md 4.2), process inheritance and debugging,
//! per-process capability slot windows (design.md 3.2), thread management
//! (design.md 3.3), the scheduler (design.md 3.4), and the hardware
//! random-number interface that will seed salts (design.md 1.1.26);
//! salts arrive as caller-supplied kernel entropy arguments until that
//! interface exists.
//!
//! # Concurrency
//!
//! The table is single-owner and not `Sync`/`Send` beyond the backing
//! store's autotraits; the scheduler increment (design.md 3.4) defines the
//! ordering contract for cross-CPU process management.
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

pub mod error;
pub mod state;
pub mod table;

#[cfg(kani)]
mod proofs;

pub use error::ProcError;
pub use state::ProcessState;
pub use table::{Pid, ProcEntry, ProcessTable};
