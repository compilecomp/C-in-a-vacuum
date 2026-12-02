// CEP:FILE: source/kernel/civ-ipc/src/gate.rs
// CEP:WHAT: The channel capability gate: binding one send endpoint and one receive endpoint (class-validated at construction) to a bounded message queue, and the gated send/recv operations that resolve the caller's token against the registry and require the exact bound endpoint of the right class before any transfer, with every denial returning the message untouched.
// CEP:WHY: design.md 9.1 capability validation and transfer require the IPC path to authorize every operation against the endpoint capabilities, and threat model TM-3 (capability forgery) plus TM-2 (malicious caller) require that a token that is forged, stale, revoked, of the wrong class, or simply the other side's endpoint yields a typed denial with zero mutation and no message loss.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: send denies with the resolution error (EndpointForged/EndpointStale/EndpointRevoked) or SendDenied and hands the message back; recv denies with the resolution error or RecvDenied; the queue rejects with QueueFull/QueueEmpty after the gate passes; a denied operation mutates neither queue nor registry; bind rejects with the resolution errors, ClassMismatch, or BackingTooSmall.
// CEP:ASSUMES: The registry stays the sole minting authority and is re-consulted on every operation, so revocation between calls takes effect immediately; the channel is single-owner (not Sync/Send beyond the backing store's autotraits) until the design.md 3.5 locking increment; blocking send/recv is ticket CEP-149; cross-process token transfer is ticket CEP-151.
// CEP:COST: send and recv are O(1) plus the O(1) registry resolution; bind is O(1); no allocation.
// CEP:EVIDENCE: unit tests in source/kernel/civ-ipc/tests/ipc_tests.rs; Kani harnesses proof_capability_gate_enforced (iff-condition and no-loss denial), proof_message_transfer_once, and proof_send_recv_fifo_conservation.
// CEP:SECURITY: This module is the IPC authorization boundary (TM-2, TM-3): tokens are untrusted u64 values, resolution precedes every transfer, and denials disclose nothing beyond the typed error.
//! The capability-gated channel binding two endpoints to a queue.

use crate::endpoint::{EndpointClass, EndpointId, EndpointRegistry};
use crate::error::IpcError;
use crate::message::Message;
use crate::queue::MessageQueue;

/// A gated channel: one send endpoint, one receive endpoint, one queue.
///
/// The bound endpoints are validated against the registry at
/// construction (both live, classes forming a send/receive pair).
/// Every `send` and `recv` re-resolves the caller's token against
/// the registry and requires it to be the exact bound endpoint of
/// the exact class, so a token that was valid at bind time but
/// revoked since denies closed, and no foreign or forged token
/// transfers anything.
// CEP:WHAT: The channel binding a send endpoint, a receive endpoint, and a bounded queue behind the capability gate.
// CEP:WHY: design.md 12.4 IPC API and 9.1 capability validation: the channel is the object processes hold endpoints of, and the per-operation token check is the capability enforcement point (TM-3).
// CEP:STATUS: complete
// CEP:FAILURE: typed denials with zero mutation (see the file header); the message is handed back on every send denial.
// CEP:ASSUMES: The registry is re-consulted per operation; single-owner; non-blocking (CEP-149).
// CEP:COST: O(1) per operation plus O(1) resolution.
// CEP:EVIDENCE: tests/ipc_tests.rs; proof_capability_gate_enforced, proof_message_transfer_once.
// CEP:SECURITY: The authorization boundary of the IPC path (TM-2, TM-3): exact-token, exact-class, live-generation checks precede every transfer.
#[derive(Debug)]
pub struct Channel<'a> {
    pub(crate) queue: MessageQueue<'a>,
    pub(crate) send_endpoint: EndpointId,
    pub(crate) recv_endpoint: EndpointId,
}

impl<'a> Channel<'a> {
    /// Binds a channel from two live endpoints and a queue backing.
    ///
    /// Both identifiers must resolve in the registry, the send
    /// identifier must be of class `Send`, and the receive identifier
    /// of class `Receive`; presenting the same identifier twice fails
    /// the class pairing (a slot holds exactly one class). The queue
    /// backing must be nonzero-length.
    // CEP:ID: CS-d287
    // CEP:WHAT: Constructs the channel by resolving both endpoint identifiers, validating the send/receive class pairing, and building the bounded queue over the caller backing.
    // CEP:WHY: design.md 9.1 object binding and TM-3: the channel's authority is fixed at construction from validated capabilities, so a mismatched pair (two sends, a receive bound as sender, a repeated identifier) can never gain transfer rights.
    // CEP:STATUS: complete
    // CEP:FAILURE: the resolution errors (EndpointForged/EndpointStale/EndpointRevoked) from either identifier, ClassMismatch when the classes do not form a send/receive pair, BackingTooSmall for an empty message backing; no state is mutated on any rejection.
    // CEP:ASSUMES: The registry remains the mint authority after binding (per-operation re-resolution is what keeps later revocation effective).
    // CEP:COST: O(1); two resolutions, two class checks, one queue construction.
    // CEP:EVIDENCE: test_bind_rejects_class_mismatch; proof_capability_gate_enforced.
    // CEP:SECURITY: Untrusted identifier inputs (TM-2): both tokens are fully resolved before the channel exists.
    pub fn new(
        registry: &EndpointRegistry,
        send_endpoint: EndpointId,
        recv_endpoint: EndpointId,
        backing: &'a mut [Message],
    ) -> Result<Channel<'a>, IpcError> {
        let send_class = registry.lookup(send_endpoint)?;
        let recv_class = registry.lookup(recv_endpoint)?;
        if send_class != EndpointClass::Send || recv_class != EndpointClass::Receive {
            return Err(IpcError::ClassMismatch);
        }
        let queue = MessageQueue::new(backing)?;
        Ok(Self {
            queue,
            send_endpoint,
            recv_endpoint,
        })
    }

    /// The number of messages waiting in the channel.
    // CEP:WHAT: Returns the channel's queued-message count.
    // CEP:WHY: Occupancy accounting for poll-style callers and the capacity-exactness witnesses in tests and harnesses.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Delegates to the queue's occupancy.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: pending asserts across tests/ipc_tests.rs.
    #[inline]
    pub fn pending(&self) -> usize {
        self.queue.len()
    }

    /// Sends one message through the send gate (transfer-once).
    ///
    /// The token must resolve in the registry and be exactly the
    /// bound send endpoint; then the message moves into the queue
    /// (the caller no longer holds it) or the queue answers
    /// `QueueFull` and the message is handed back. Every denial
    /// (forged, stale, revoked, wrong endpoint, wrong class) pairs
    /// the typed error with the untouched message, so a denied send
    /// consumes nothing and loses nothing.
    // CEP:ID: CS-d288
    // CEP:WHAT: Sends one message after resolving the token and requiring the exact bound send endpoint of the send class, returning the message on every rejection.
    // CEP:WHY: design.md 9.1 capability validation and TM-3/TM-2: the transfer must be authorized per operation (a token revoked since bind must deny), and the no-loss denial is the anti-drop guarantee for the sender's only copy.
    // CEP:STATUS: complete
    // CEP:FAILURE: Err((resolution error, message)) when the token does not resolve; Err((SendDenied, message)) when it resolves but is not the bound send endpoint; Err((QueueFull, message)) when the gate passes and the queue is at capacity; all denials leave queue and registry unchanged and the message untouched.
    // CEP:ASSUMES: The registry is consulted live on every call; the queue stays single-owner.
    // CEP:COST: O(1); one resolution, one class test, one identifier compare, one bounded enqueue.
    // CEP:EVIDENCE: test_send_denied_on_mismatched_token, test_send_denied_with_forged_token; proof_capability_gate_enforced (iff-condition and message intactness), proof_message_transfer_once, proof_send_recv_fifo_conservation.
    // CEP:SECURITY: Untrusted token and payload (TM-2, TM-3): authorization precedes any queue mutation, and denial returns the sender's property undamaged.
    pub fn send(
        &mut self,
        registry: &EndpointRegistry,
        token: EndpointId,
        message: Message,
    ) -> Result<(), (IpcError, Message)> {
        match registry.lookup(token) {
            Err(error) => Err((error, message)),
            Ok(class) => {
                if class != EndpointClass::Send || token != self.send_endpoint {
                    return Err((IpcError::SendDenied, message));
                }
                self.queue.push(message)
            }
        }
    }

    /// Receives one message through the receive gate (transfer-once).
    ///
    /// The token must resolve in the registry and be exactly the
    /// bound receive endpoint; then the oldest queued message moves
    /// out to the caller, or the queue answers `QueueEmpty`. Denials
    /// (forged, stale, revoked, wrong endpoint, wrong class) are
    /// typed and mutate nothing.
    // CEP:ID: CS-d289
    // CEP:WHAT: Receives the oldest message after resolving the token and requiring the exact bound receive endpoint of the receive class.
    // CEP:WHY: design.md 9.1 capability validation and TM-3/TM-2: only the receiver holding the live receive capability may drain the queue, and revocation of that capability closes the receive path immediately.
    // CEP:STATUS: complete
    // CEP:FAILURE: the resolution errors when the token does not resolve; RecvDenied when it resolves but is not the bound receive endpoint; QueueEmpty when the gate passes and the queue holds nothing; all denials mutate nothing.
    // CEP:ASSUMES: The registry is consulted live on every call; the popped message becomes the caller's property.
    // CEP:COST: O(1); one resolution, one class test, one identifier compare, one dequeue.
    // CEP:EVIDENCE: test_recv_denied_on_mismatched_token, test_recv_denied_with_revoked_endpoint; proof_capability_gate_enforced, proof_send_recv_fifo_conservation, proof_message_transfer_once.
    // CEP:SECURITY: Untrusted token (TM-2, TM-3): the gate runs before any queue read, so a forged receiver learns nothing, not even whether the queue is empty.
    pub fn recv(
        &mut self,
        registry: &EndpointRegistry,
        token: EndpointId,
    ) -> Result<Message, IpcError> {
        let class = registry.lookup(token)?;
        if class != EndpointClass::Receive || token != self.recv_endpoint {
            return Err(IpcError::RecvDenied);
        }
        self.queue.pop()
    }
}
