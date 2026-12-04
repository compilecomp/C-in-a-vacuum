// CEP:FILE: source/kernel/civ-thread/src/lib.rs
// CEP:WHAT: Crate root for the CIV thread manager (design.md 3.3).
// CEP:WHY: Wires the lifecycle state machine, the thread table, the stack and register-context models (the fixed-layout register file with the generational frame discipline, ticket CEP-92), the bounded TLS model, migration, and accounting behind one no_std surface so the kernel's thread boundary depends on a single proof-backed unit with typed failures, while the register-context model stays host-testable with the real register access, the real XSAVE use, and the stack switch recorded as the port-side residual.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: One table instance per backing store at a time; enforced by the borrow checker through the &mut [ThreadEntry] backing store. Thread identifiers are opaque u64 values; holders cannot inspect slot internals beyond the API. The register-context model is a model: no real register access and no context switch happen in this crate — the port's real capture (the interrupt frame plus the callee-saved pushes), the real XSAVE/XRSTOR use, the swapcontext-equivalent, and the stub stack switch are the ticket CEP-92 port residual, declared here and in src/context.rs.
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-thread (three test binaries); cargo kani -p civ-thread (recorded central run 2026-12-01 for CS-b12 through CS-b16; the CEP-92 increment's recorded runs for CS-b64 through CS-b66, logs in verification/evidence/kani/); entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem is the thread boundary of the execution model (design.md 3.3, 9.1; threat model TM-3 identifier-forgery class); every API treats thread identifiers and raw mask, stack, or frame arguments as untrusted and fails closed.
//! CIV thread manager.
//!
//! A fixed-capacity thread table over a caller-provided backing store. Each
//! slot holds the lifecycle state, owning process, stack metadata, saved
//! register context (the fixed-layout register file with its validity
//! generation), bounded thread-local storage, affinity mask, generation
//! counter, and accounting counters of one thread. A thread identifier packs
//! a slot index and a generation; the generation makes stale or forged
//! identifiers fail closed at resolution time. The register context is a
//! model: `save_context` snapshots a caller-supplied register image into a
//! caller-provided fixed-layout frame (the interpreted register words plus
//! the never-interpreted XSAVE-region bytes), and `restore_context` reloads
//! it under the validity-generational discipline; no real register access
//! or context switch happens here (the port residual, ticket CEP-92).
//!
//! # Invariants
//!
//! 1. Legal transitions only: every state change goes through
//!    `ThreadState::can_transition`; an illegal transition is refused with
//!    `ThreadError::IllegalTransition` and leaves the state unchanged.
//! 2. Fail closed: every operation resolves the identifier first; exactly
//!    the identifiers whose slot index is in range, the slot is allocated,
//!    and the generation matches are accepted; every other u64 value is
//!    rejected with a typed error.
//! 3. Reap closes access: after `reap` succeeds, the same identifier never
//!    resolves again (the generation has advanced past it). Residual: after
//!    2^48 reaps of one slot the 48-bit generation wraps, so a pre-wrap
//!    identifier with generation zero can alias the slot (declared here and
//!    in the reap operation's assumptions, threat class TM-3; not silently
//!    assumed).
//! 4. Stack invariants by type: a `ThreadStack` value exists only after the
//!    constructor accepted base (16-byte aligned), size (nonzero,
//!    page-multiple), and representable base + size, and stores
//!    top = base + size.
//! 5. Destruction scrubs: `destroy` clears the stack, the saved register
//!    context, TLS, affinity, owner, and accounting, so a reused slot can
//!    never observe a destroyed thread's resources or data.
//! 6. Free-list integrity: the intrusive free list covers exactly the
//!    unallocated slots, each exactly once.
//! 7. No panic on any input: all index arithmetic is bounds-checked, all
//!    identifier arithmetic is total over u64, and all accounting arithmetic
//!    is checked or saturating.
//! 8. Context discipline: a thread holds a saved register context exactly
//!    between `save_context` and the next `dispatch`, `exit`, or `destroy`;
//!    `preempt` and `block` refuse `ContextMissing` until a capture is
//!    recorded, and `restore_context` accepts only a frame whose shape,
//!    alignment, and generation match the current record (the table-global
//!    monotonic generation makes every stale or foreign frame fail closed).
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 3.3 surfaces: thread object, thread identifier
//! allocator, thread stack (metadata model), register context (the
//! fixed-layout register-file model over caller-provided frames with the
//! validity-generational discipline), thread-local storage (bounded array
//! model), thread creation, destruction, blocking, waking, cancellation,
//! migration (affinity mask), and thread accounting. UNDEFINED at this
//! increment, declared here rather than silently assumed: the real register
//! access and context switch behind the register-context model (the port's
//! interrupt-frame and callee-saved capture, the real XSAVE/XRSTOR use, the
//! swapcontext-equivalent, and the stub stack switch — ticket CEP-92's
//! port-side residual), real stack memory management including guard pages
//! (design.md 4.x integration), scheduler enforcement of affinity,
//! priorities, and run queues (design.md 3.4), wait-queue and
//! synchronization object identities (design.md 3.5), and kernel-stack
//! switching (design.md 3.1).
//!
//! # Integration points
//!
//! The `owner` field is an opaque u64 process identifier. Its validity,
//! lifetime, and authority are the process manager's contract (civ-proc,
//! design.md 3.2); this crate validates only nonzero and depends on no
//! process-manager code, so the two tables compose without a build edge.
//!
//! # Concurrency
//!
//! The table is single-owner and not `Sync`/`Send` beyond the backing
//! store's autotraits; the scheduler increment (design.md 3.4) defines the
//! ordering contract for cross-CPU thread management.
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

pub mod accounting;
pub mod block;
pub mod context;
pub mod entry;
pub mod error;
pub mod id;
pub mod migrate;
pub mod stack;
pub mod state;
pub mod table;
pub mod tls;

#[cfg(kani)]
mod proofs;

pub use block::BlockReason;
pub use context::{
    GeneralRegister, RegisterContext, RegisterFile, FRAME_ALIGNMENT_BYTES, FRAME_BYTES,
    FRAME_MAGIC, XSAVE_REGION_BYTES,
};
pub use entry::ThreadEntry;
pub use error::ThreadError;
pub use id::{
    ThreadId, GENERATION_BITS, GENERATION_MASK, MAX_SLOT_INDEX, MAX_TABLE_CAPACITY, SLOT_INDEX_BITS,
};
pub use migrate::MAX_CPU_NUMBER;
pub use stack::{ThreadStack, STACK_ALIGNMENT_BYTES, STACK_PAGE_BYTES};
pub use state::ThreadState;
pub use table::{ThreadTable, CANCELLED_EXIT_CODE};
pub use tls::TLS_PAIR_CAPACITY;
