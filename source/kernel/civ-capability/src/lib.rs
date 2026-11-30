// CEP:FILE: source/kernel/civ-capability/src/lib.rs
// CEP:WHAT: Crate root for the CIV capability subsystem (design.md 9.1 authority system).
// CEP:WHY: Wires the rights bitset, the capability table, and the error taxonomy behind one no_std surface so the kernel's authority checks depend on a single proof-backed unit (Kani results UNVERIFIED until recorded runs) with typed failures.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: One table instance per backing store at a time; enforced by the borrow checker through the &mut [Slot] backing store. Handles are opaque u64 values; holders cannot inspect slot internals beyond the API.
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-capability; cargo kani -p civ-capability; entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem is the kernel's authority boundary (design.md 9.1, threat model TM-3); every API treats handles and right requests as untrusted and fails closed.
//! CIV capability subsystem.
//!
//! A fixed-capability table over a caller-provided backing store. Each slot
//! holds the rights, target object, and a generation counter for one
//! capability. A handle packs a slot index and a generation; the generation
//! makes stale or forged handles fail closed at lookup time.
//!
//! # Invariants
//!
//! 1. Attenuation only: every capability created by `derive` holds a rights
//!    set that is a subset of its parent's rights at derivation time.
//! 2. Fail closed: `lookup` accepts exactly the handles whose slot index is
//!    in range, the slot is allocated, and the generation matches; every
//!    other u64 value is rejected with a typed error.
//! 3. Revocation closes access: after `revoke` succeeds, the same handle
//!    never resolves again (the generation has advanced past it), and after
//!    `revoke_subtree` succeeds no capability derived from the revoked root
//!    resolves again. Residual: after 2^32 revocations of one slot the u32
//!    generation wraps, so a pre-wrap handle with generation 0 can alias the
//!    slot (recorded in threat model TM-3, not silently assumed).
//! 4. No panic on any input: all index arithmetic is bounds-checked, all
//!    right-set arithmetic is total over u64.
//!
//! 5. Free-list integrity: the intrusive free list threaded through
//!    `SlotEntry::next_free` starting at `free_head` covers exactly the
//!    unallocated slots, each exactly once, and no allocated slot is on it;
//!    `alloc` and `derive` pop it, `revoke` pushes onto it, and the Kani
//!    harness `proof_free_list_covers_free_slots` pins the invariant over
//!    the bounded model.
//!
//! # Implemented design.md 9.1 surfaces
//!
//! Representation, allocation (O(1) via the intrusive free list, ticket
//! CEP-13 closed), validation, derivation with parent linkage, attenuation,
//! revocation, and cascading revocation (ticket CIV-5 closed at this
//! increment; `revoke_subtree` invalidates the named capability and every
//! direct or transitive derivation of it). Capability transfer between
//! processes and the authority audit remain UNDEFINED at this increment and
//! are declared here rather than silently assumed (design.md 0.3); the
//! process-manager increment owns them.
//!
//! # Concurrency
//!
//! The table is single-owner and not `Sync`/`Send` beyond the backing
//! store's autotraits; the authority model (design.md 9.1 authority audit)
//! will define its own ordering contract at the process-manager increment.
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
pub mod rights;
pub mod table;

#[cfg(kani)]
mod proofs;
#[cfg(kani)]
mod proofs_cascade;

pub use error::CapabilityError;
pub use rights::{Rights, RIGHT_EXECUTE, RIGHT_GRANT, RIGHT_MAP, RIGHT_READ, RIGHT_WRITE};
pub use table::{CapabilityTable, Handle, SlotEntry};
