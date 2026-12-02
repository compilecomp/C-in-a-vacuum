// CEP:FILE: source/kernel/civ-ipc/src/error.rs
// CEP:WHAT: The typed failure taxonomy for the inter-process communication model: one enum covering endpoint forgery, staleness, revocation, registry and queue capacity, capability denial at both channel ends, bind-time class mismatch, and undersized caller backing.
// CEP:WHY: design.md 12.4 requires an IPC API with versioned, total failure semantics and standards chapter 50 requires one typed error enum per crate covering every failure mode with fail-closed behavior, so no IPC path can panic or silently drop a message (threat model TM-2: every caller argument, endpoint identifier, and message payload is untrusted).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The enum is data only; every variant is produced by a typed rejection in endpoint.rs, queue.rs, or gate.rs, and every rejection leaves the registry, queue, and caller message state untouched.
// CEP:ASSUMES: The taxonomy is closed at this increment: blocking-related failures (a parked sender or receiver) cannot exist while send and recv are strictly non-blocking (ticket CEP-149).
// CEP:COST: Zero-sized discriminant set; Copy type; no runtime cost beyond the discriminant.
// CEP:EVIDENCE: Every variant is constructed and asserted in source/kernel/civ-ipc/tests/ipc_tests.rs; Kani harnesses proof_send_recv_fifo_conservation, proof_endpoint_generation_isolation, proof_capacity_exactness, proof_capability_gate_enforced, and proof_message_transfer_once pin the exact rejection classes over symbolic inputs.
// CEP:SECURITY: The failure taxonomy is the fail-closed boundary against malicious callers (threat model TM-2) and capability forgers (TM-3): denial and rejection arms are typed so the caller cannot distinguish internal state beyond the documented contract.
//! The typed failure taxonomy for the IPC model.

/// Every failure mode of the inter-process communication model.
///
/// The taxonomy splits into four groups: endpoint identity failures
/// (`EndpointForged`, `EndpointStale`, `EndpointRevoked`), capacity
/// failures (`RegistryFull`, `QueueFull`, `QueueEmpty`), capability
/// denials at the channel ends (`SendDenied`, `RecvDenied`), and
/// construction failures (`ClassMismatch`, `BackingTooSmall`).
/// Every failure is transactional: the operation that produced it
/// mutated nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcError {
    /// The endpoint identifier was never minted by this registry: the
    /// slot index is out of bounds, the reserved high bits are nonzero,
    /// or the slot has never been allocated (threat model TM-3).
    EndpointForged,
    /// The slot is live under a different generation: the identifier
    /// refers to an earlier incarnation of a reused slot.
    EndpointStale,
    /// The endpoint was revoked and the slot has not been reused yet;
    /// every outstanding identifier for it fails closed.
    EndpointRevoked,
    /// The registry backing has no vacant slot left to mint.
    RegistryFull,
    /// The queue is at capacity; the pushed message was handed back to
    /// the caller unchanged (transfer did not happen).
    QueueFull,
    /// The queue holds no message to receive or peek.
    QueueEmpty,
    /// The presented token is not the channel's live send endpoint
    /// (wrong endpoint, wrong class, or not the bound identifier); the
    /// message was handed back to the caller unchanged.
    SendDenied,
    /// The presented token is not the channel's live receive endpoint;
    /// nothing was received and the queue is unchanged.
    RecvDenied,
    /// Binding paired two endpoints whose classes do not form a
    /// send/receive pair, or one identifier twice.
    ClassMismatch,
    /// A caller backing store was empty (zero-length), so the registry
    /// or queue cannot be constructed.
    BackingTooSmall,
}
