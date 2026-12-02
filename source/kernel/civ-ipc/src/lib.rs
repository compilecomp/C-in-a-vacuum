// CEP:FILE: source/kernel/civ-ipc/src/lib.rs
// CEP:WHAT: Crate root for the CIV inter-process communication model (design.md 12.4 IPC API, 9.1 capability transfer, 3.5 wait-queue boundary): module wiring for the message shape, the generational endpoint registry, the bounded FIFO queue, the capability gate, the error taxonomy, and the Kani harnesses.
// CEP:WHY: design.md 12.4 requires an IPC API and 9.1 requires capability-checked transfer between processes; wiring the message, endpoint, queue, and gate models behind one no_std surface gives the kernel a single proof-backed IPC unit with typed failures, and records the blocking, variable-payload, and cross-process-transfer boundaries (tickets CEP-149, CEP-150, CEP-151) at the crate edge.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: One channel and one registry per backing store at a time, enforced by the borrow checker through the mutable backing borrows; every identifier, token, and payload is untrusted input (threat model TM-2); tokens minted by one registry never validate in another (single-registry model at this increment; cross-process transfer is ticket CEP-151).
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-ipc; cargo kani -p civ-ipc per harness (logs in verification/evidence/kani/ at integration); entries in the proof registry.
// CEP:SECURITY: The crate is the kernel's IPC authorization and transport model (design.md 12.4, 9.1; TM-2 malicious caller, TM-3 capability forgery): every public operation treats its arguments as untrusted and fails closed.
//! CIV inter-process communication model (design.md 12.4, 9.1, 3.5).
//!
//! A hardware-free, scheduler-free model of bounded message queues
//! between processes. It has four parts: the fixed-shape
//! [`Message`] (a sixteen-byte payload triple), the generational
//! [`EndpointRegistry`] that mints and revokes unforgeable
//! [`EndpointId`] tokens, the bounded FIFO [`MessageQueue`] over
//! caller backing, and the capability-gated [`Channel`] that binds
//! one send endpoint and one receive endpoint to one queue and
//! authorizes every transfer against the live registry state.
//!
//! # Endpoint encoding and generation isolation
//!
//! An `EndpointId` is one u64: slot index in bits `0..32`, live u16
//! generation in bits `32..48`, and reserved zero bits `48..64`.
//! Resolution succeeds exactly when the reserved bits are zero, the
//! index is inside the backing, the slot is allocated, and the
//! identifier's generation equals the slot's live generation.
//! Every mint advances the slot's generation, so the first mint of a
//! fresh slot yields generation one (the all-zero raw word can never
//! resolve), reuse of a revoked slot advances past every outstanding
//! identifier, and forged, stale, and revoked tokens fail closed
//! with `EndpointForged`, `EndpointStale`, and `EndpointRevoked`
//! (the civ-proc `Pid` and civ-vfs descriptor pattern; threat model
//! TM-3). One residual is documented, not hidden: a slot re-created
//! 65536 times wraps its u16 generation and can alias a pre-wrap
//! identifier; no kernel channel approaches that churn.
//!
//! # Transfer-once message ownership
//!
//! A message sits in exactly one place at any time: the sender's
//! variable, one queue slot, or the receiver's variable. `send` and
//! `push` take the message by value, so a successful transfer is a
//! move the compiler enforces, and every rejection returns the
//! message paired with the typed error: a denied or full send
//! consumes nothing and loses nothing. `recv` moves the message out
//! to the receiver. No path duplicates a message, and the Kani
//! harness `proof_message_transfer_once` pins the conservation law
//! (source plus queue plus delivered always sums to the sent count)
//! over bounded adversarial sequences.
//!
//! # The capability gate
//!
//! A `Channel` binds a send endpoint and a receive endpoint
//! validated at construction (live, correct classes, a
//! send/receive pair). Every `send` and `recv` re-resolves the
//! caller's token against the registry and requires the exact bound
//! endpoint of the exact class: a token revoked since binding denies
//! closed, a foreign process's token denies closed, and the other
//! side's token denies closed (`SendDenied`/`RecvDenied`), always
//! with zero mutation of queue and registry and with the sender's
//! message returned untouched (threat model TM-2, TM-3).
//!
//! # Failure policy
//!
//! Every fallible operation returns a typed `IpcError`, and every
//! rejection is transactional: registry, queue, and message state
//! are unchanged (the queue's `QueueFull` write is guarded by the
//! capacity test before any store, and both send denials return the
//! message). The queue is bounded and strictly non-blocking:
//! `QueueFull` and `QueueEmpty` are exact (occupancy equals capacity
//! iff the next push rejects; zero iff the next pop rejects), which
//! the harnesses `proof_capacity_exactness` and
//! `proof_send_recv_fifo_conservation` pin over bounded symbolic
//! sequences.
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 12.4/9.1 surfaces: endpoint minting,
//! resolution, and revocation with generation isolation; bounded
//! FIFO queues with capacity-exact typed rejections; capability
//! gating of both channel ends; and the fixed-shape message with
//! transfer-once semantics. UNDEFINED at this increment, declared
//! here rather than silently assumed: blocking send/recv and the
//! park/unpark wait-queue integration with the scheduler and
//! civ-sync (design.md 3.5 wait queues; ticket CEP-149),
//! variable-length payload channels and shared-memory transport
//! beyond the fixed message shape (design.md 12.4; ticket CEP-150),
//! cross-process endpoint capability transfer and attenuation
//! through the civ-capability table (design.md 9.1; ticket
//! CEP-151), multi-CPU channel locking (design.md 3.5), and the
//! syscall ABI marshalling of the API.
//!
//! # Integration points
//!
//! Depends on: nothing at this increment (the model is
//! self-contained over caller backing). Declared future
//! dependencies: the scheduler and civ-sync park/unpark surface for
//! blocking operations (CEP-149), the civ-capability table for
//! cross-process endpoint transfer (CEP-151), and the process
//! manager's exit path, which will revoke a process's endpoints on
//! teardown. Depended on by: the syscall IPC layer (design.md 12.4)
//! and every kernel service that communicates by message rather
//! than shared state.
//!
//! # Concurrency
//!
//! A `Channel`, `MessageQueue`, and `EndpointRegistry` are
//! single-owner objects, not Sync or Send beyond the backing
//! stores' autotraits; the design.md 3.5 synchronization increment
//! defines the locking and memory-ordering contract for cross-CPU
//! channels (the per-operation registry re-resolution is the seam
//! where that locking will attach). Each public method's effect is
//! atomic with its call: no intermediate observable states, and
//! failures mutate nothing.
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

pub mod endpoint;
pub mod error;
pub mod gate;
pub mod message;
pub mod queue;

#[cfg(kani)]
mod proofs;

#[cfg(kani)]
mod proofs_endpoint;

pub use endpoint::{
    EndpointClass, EndpointId, EndpointRegistry, EndpointSlot, GENERATION_MASK, GENERATION_SHIFT,
    INDEX_MASK, RESERVED_SHIFT,
};
pub use error::IpcError;
pub use gate::Channel;
pub use message::Message;
pub use queue::MessageQueue;
