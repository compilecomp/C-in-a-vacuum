// CEP:FILE: source/kernel/civ-block/src/lib.rs
// CEP:WHAT: Crate root for the CIV block I/O layer model (design.md 6.1 block layer, 5.3 driver implementation rules, 6.4 storage security): module wiring for the request domain, the block queue, the completion domain, the merge policy, the flush barrier, the error taxonomy, and the Kani harnesses.
// CEP:WHY: Wires the block-layer model behind one no_std surface so the filesystem layer and the driver ports depend on a single proof-backed unit with typed failures, and records the hardware boundary (design.md 1.6, 5.3) at the crate boundary (tickets CEP-132, CEP-133, CEP-134).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-132
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: One queue instance per backing store at a time, enforced by the borrow checker through the mutable backing slices; the device model is external (the caller injects completions); clock readings arrive as arguments (the crate holds no clock, no DMA, and no hardware register code); buffer identifiers are opaque below the class byte.
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-block; cargo kani -p civ-block (per-harness logs in verification/evidence/kani/); entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem is the kernel's block I/O authority model (design.md 6.1, 6.4; CIV-REQ storage chapter); every API treats device completions and caller arguments as untrusted and fails closed (threat model TM-1, TM-2).
//! CIV block I/O layer (design.md 6.1, 5.3, 6.4).
//!
//! A hardware-free model of the block layer between the filesystem
//! and a storage device. It has four parts: the request domain
//! (`BlockRequest`, `RequestId`), the block queue (`BlockQueue`) with
//! its bounded submission ring, outstanding request slots, and
//! completion ring, the elevator merge policy (`merge`), and the
//! flush ordering barrier (`flush`). The device itself is modeled by
//! the caller: `pop_front` hands requests to the device model, and
//! `complete` is the interrupt path where untrusted completions
//! arrive.
//!
//! # The untrusted completion boundary (TM-1)
//!
//! Design 5.3 requires device input to be treated as untrusted, and
//! the threat model's TM-1 names the attacker: a malicious device
//! with an interrupt path injecting arbitrary completions. The queue
//! therefore validates, in a fixed order and with zero state
//! mutation on every rejection: the status word (only the two
//! device-reportable words decode; the kernel-minted Timeout and
//! Cancelled words never do, so a device cannot forge kernel
//! failure statuses), the identifier (out-of-domain bits or
//! out-of-range indices reject whole, with no truncation), the
//! slot's live generation (retired or never-minted identifiers fail
//! closed as stale), the request's liveness (a completed undrained
//! request rejects as duplicate), and the flush barrier (a
//! completion that would reorder durable writes across a flush is
//! refused).
//!
//! # Request identifiers
//!
//! Identifiers are minted when the device model accepts a request:
//! the slot index in the low 32 bits, the slot's live u16
//! generation above it (the civ-proc/civ-time pattern). Draining a
//! completion frees the slot and advances its generation, so every
//! identifier for the retired request fails closed afterwards, and
//! a duplicate completion replayed before the drain fails closed as
//! a duplicate. Two wrap residuals are recorded, not silently
//! assumed: a u16 generation wraps after 65536 drains of one slot
//! (an identifier minted 65536 generations earlier can alias), and
//! the u64 submission sequence wraps after 2^64 enqueues (the flush
//! barrier's ordering witness can alias across that span). No
//! bounded system reaches either boundary; both are documented
//! limits of the encoding, like the civ-time wheel's documented
//! churn bound.
//!
//! # Flush barrier and timeouts
//!
//! A Flush request in the queue is an ordering barrier: every
//! request submitted before it must complete before it, and every
//! request submitted after it must not complete before it. One
//! pure gate enforces both directions for every retire path (device
//! completions, cancellations, and timeouts), so the order cannot
//! disagree between paths. The timeout model is deadline-exact: a
//! request fires iff `deadline < now`, never twice, and the batch
//! scan is barrier-gated (a post-flush request whose flush is still
//! in flight is left for a later scan; with a wedged device the
//! outstanding set drains by the maximum deadline, so the gate is
//! fail-safe, not a livelock).
//!
//! # Failure policy
//!
//! Every fallible operation returns a typed `BlockError` and is
//! transactional: the queue state is byte-identical after every
//! rejection. There is no drop path: the completion ring is sized
//! at construction to hold one record per request slot
//! (`RingTooSmall` otherwise), so a retirement can always record
//! its completion.
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 6.1/5.3 surfaces: request objects with
//! typed validation, bounded submission and completion rings over
//! caller backing, generation-stamped request identifiers, the
//! adjacency-merge I/O scheduler, flush ordering barriers, error
//! recovery classification (Success, DeviceError, Timeout,
//! Cancelled), and the device timeout manager. UNDEFINED at this
//! increment, declared here rather than silently assumed: the
//! NVMe-class driver port (real submission and completion queue
//! rings, doorbells, DMA; design.md 1.6; ticket CEP-132), the DMA
//! mapping integration that binds request buffers to the IOMMU/vmm
//! mappings (design.md 4.5, 5.3; ticket CEP-133), the deadline
//! source wiring the timeout scan to the civ-time clock and the
//! scheduler tick (design.md 3.4, 16.1; ticket CEP-134), DMA
//! transfer management beyond the opaque buffer identifier,
//! multi-queue and per-CPU instances with their synchronization
//! (design.md 3.5), and storage-security services above the block
//! boundary (design.md 6.4: encryption at rest, key lifecycle, and
//! crash consistency belong to the filesystem and crypto layers;
//! this crate contributes only the untrusted-completion boundary
//! they build on).
//!
//! # Integration points
//!
//! Depends on: nothing at this increment. Declared future
//! dependencies: the NVMe driver port of ticket CEP-132 (which
//! drives `pop_front`, rings the doorbell, and injects
//! `complete`), the DMA mapping integration of ticket CEP-133
//! (which defines what a buffer identifier resolves to), and the
//! civ-time clock of ticket CEP-134 (which supplies every `now`
//! reading). Depended on by: the filesystem framework (design.md
//! 6.2; writeback submits requests and drains completions).
//!
//! # Concurrency
//!
//! A `BlockQueue` is single-owner (the driver's completion path)
//! and not Sync or Send beyond the backing stores' autotraits;
//! cross-CPU queue access requires the design.md 3.5
//! synchronization increment. Each public method's effect is atomic
//! with its call: no intermediate observable states, and failures
//! mutate nothing.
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

pub mod completion;
pub mod error;
pub mod flush;
pub mod merge;
pub mod queue;
pub mod request;
pub mod scheduler;

#[cfg(kani)]
mod proofs;
#[cfg(kani)]
mod proofs_completion;
#[cfg(kani)]
mod proofs_flush;
#[cfg(kani)]
mod proofs_merge;
#[cfg(kani)]
mod proofs_timeout;

pub use completion::{Completion, IoStatus, DEVICE_STATUS_CANCELLED, DEVICE_STATUS_ERROR};
pub use completion::{DEVICE_STATUS_SUCCESS, DEVICE_STATUS_TIMEOUT};
pub use error::BlockError;
pub use merge::{MergeDecision, MERGE_COUNT_MAX};
pub use queue::{BlockQueue, QueueState, RequestSlot, SubmitOutcome, SubmitSlot};
pub use request::{
    buffer_class, BlockRequest, Opcode, RequestId, BUFFER_CLASS_SHIFT, REQUEST_ID_DOMAIN_LIMIT,
    REQUEST_ID_HIGH_SHIFT,
};
pub use request::{REQUEST_GENERATION_MASK, REQUEST_GENERATION_SHIFT, REQUEST_INDEX_MASK};
