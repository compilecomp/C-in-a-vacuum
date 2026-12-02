// CEP:FILE: source/kernel/civ-ipc/src/queue.rs
// CEP:WHAT: The bounded FIFO message queue over a caller-provided ring backing: wrap-safe u32 head/tail arithmetic, capacity-exact push (typed QueueFull with the message handed back), pop and peek (typed QueueEmpty), and occupancy accounting.
// CEP:WHY: design.md 12.4 requires the IPC API's message transport to be bounded and total, and design.md 3.5 makes blocking integration a separate increment (ticket CEP-149), so this queue is strictly non-blocking: every capacity and emptiness condition is an exact typed rejection with zero mutation, and FIFO order is exact across the u32 wrap.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: push returns QueueFull paired with the untouched message when occupancy equals capacity; pop and peek return QueueEmpty at occupancy zero; a failed operation leaves head, tail, and every backing slot unchanged; no panic on any input.
// CEP:ASSUMES: The backing is nonzero-length and its capacity stays below the u32 word range (the constructor rejects empty backings with BackingTooSmall; capacities at or above 2^31 slots are outside the modeled window and keep the wrapping occupancy difference exact); the queue is single-owner (not Sync/Send beyond the backing store's autotraits) until the design.md 3.5 locking increment defines the cross-CPU contract; message payloads are untrusted data (TM-2) and are never interpreted here.
// CEP:COST: push, pop, and peek are O(1); occupancy and capacity are O(1); all operations allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-ipc/tests/ipc_tests.rs; Kani harnesses proof_send_recv_fifo_conservation, proof_capacity_exactness, and proof_message_transfer_once.
// CEP:SECURITY: The queue is the transport store between the gate and the receiver: no authorization happens here (gate.rs owns it), so a malicious payload cannot elevate anything (TM-2), and no message is duplicated, partially enqueued, or lost on any rejection path.
//! The bounded FIFO message queue over caller backing.

use crate::error::IpcError;
use crate::message::Message;

/// A bounded FIFO queue of messages over a caller-provided backing.
///
/// The ring uses two free-running u32 counters, `head` (the next
/// dequeue position) and `tail` (the next enqueue position); the
/// occupancy is the wrapping difference `tail - head`, which stays
/// exact across the u32 wrap for every capacity below 2^31. The
/// physical slot of a counter is `counter % capacity`. A message
/// sits in exactly one slot between a successful push and its pop
/// (the transfer-once contract of `Message`).
// CEP:WHAT: The bounded FIFO message queue over a caller ring backing.
// CEP:WHY: design.md 12.4 message queues between processes: the bounded non-blocking store with exact FIFO and typed full/empty rejections is the transport half of the IPC model, and caller backing keeps it allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: QueueFull (push at capacity, message handed back), QueueEmpty (pop/peek at zero occupancy); zero mutation on every rejection.
// CEP:ASSUMES: Single owner at a time (the &mut borrow); capacity below 2^31 keeps the wrapping occupancy exact; blocking push/pop is ticket CEP-149.
// CEP:COST: O(1) push/pop/peek; no allocation.
// CEP:EVIDENCE: tests/ipc_tests.rs; proof_send_recv_fifo_conservation, proof_capacity_exactness, proof_message_transfer_once.
// CEP:SECURITY: Payloads are untrusted opaque data (TM-2); the queue enforces bounds and order only.
#[derive(Debug)]
pub struct MessageQueue<'a> {
    pub(crate) backing: &'a mut [Message],
    pub(crate) head: u32,
    pub(crate) tail: u32,
    pub(crate) capacity: u32,
}

impl<'a> MessageQueue<'a> {
    /// Builds a queue over a caller backing array.
    ///
    /// The backing length is the fixed capacity; the queue starts
    /// empty. Slot contents are unconstrained (they are never read
    /// before being written by a push).
    // CEP:WHAT: Constructs the queue over a nonzero-length caller backing array.
    // CEP:WHY: The kernel model stores queued messages in caller memory; the nonzero requirement is the capacity floor (a zero-capacity queue could never transfer and would conflate the Full and Empty rejections).
    // CEP:STATUS: complete
    // CEP:FAILURE: BackingTooSmall for a zero-length backing; no state is written.
    // CEP:ASSUMES: Capacity stays below 2^31 slots so the wrapping occupancy difference is exact; contents are caller data and unread until written.
    // CEP:COST: O(1); one length check.
    // CEP:EVIDENCE: test_queue_rejects_empty_backing.
    #[inline]
    pub fn new(backing: &'a mut [Message]) -> Result<Self, IpcError> {
        if backing.is_empty() {
            return Err(IpcError::BackingTooSmall);
        }
        let capacity = backing.len() as u32;
        Ok(Self {
            backing,
            head: 0,
            tail: 0,
            capacity,
        })
    }

    /// The fixed capacity in messages.
    // CEP:WHAT: Returns the fixed capacity in messages.
    // CEP:WHY: Capacity accounting lets callers detect the QueueFull boundary and size backings.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Fixed for the queue's lifetime.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: capacity asserts in tests/ipc_tests.rs.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity as usize
    }

    /// The number of queued messages.
    // CEP:WHAT: Returns the current occupancy.
    // CEP:WHY: Occupancy accounting is the capacity-exactness witness (occupancy equals capacity iff the next push is Full, zero iff the next pop is Empty).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Capacity below 2^31 keeps the wrapping difference exact.
    // CEP:COST: O(1); one wrapping subtraction.
    // CEP:EVIDENCE: occupancy asserts across tests/ipc_tests.rs; exactness in proof_capacity_exactness.
    #[inline]
    pub fn len(&self) -> usize {
        self.tail.wrapping_sub(self.head) as usize
    }

    /// True when the queue holds no message.
    // CEP:WHAT: Reports queue emptiness.
    // CEP:WHY: Readability of the Empty rejection's precondition.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: Same as len.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: emptiness asserts across tests/ipc_tests.rs.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.tail == self.head
    }

    /// Enqueues one message (transfer-once).
    ///
    /// On success the message has moved into the queue: the caller no
    /// longer holds it (the by-value parameter is the move) and the
    /// queue holds the only copy. On `QueueFull` the message is
    /// returned paired with the error, the queue is byte-identical to
    /// its before-state, and nothing was consumed.
    // CEP:ID: CS-d284
    // CEP:WHAT: Enqueues one message with capacity-exact rejection: the write happens only below capacity and the message is handed back on QueueFull.
    // CEP:WHY: design.md 12.4 bounded queues and the transfer-once contract: the overflow path must be transactional (no partial enqueue) and lossless (the message is handed back), which the error-paired return states and proof_capacity_exactness pins.
    // CEP:STATUS: complete
    // CEP:FAILURE: Err((QueueFull, message)) at occupancy == capacity, with head, tail, and every slot unchanged; the message is returned untouched.
    // CEP:ASSUMES: Single-owner queue; capacity below 2^31.
    // CEP:COST: O(1); one occupancy test, one modular slot write, one wrapping increment.
    // CEP:EVIDENCE: test_queue_full_returns_message_unchanged; proof_send_recv_fifo_conservation, proof_capacity_exactness, proof_message_transfer_once.
    // CEP:SECURITY: The payload is untrusted data (TM-2) and is stored, never interpreted; capacity is enforced before any write, so a flooding sender cannot overwrite adjacent memory.
    pub fn push(&mut self, message: Message) -> Result<(), (IpcError, Message)> {
        if self.tail.wrapping_sub(self.head) >= self.capacity {
            return Err((IpcError::QueueFull, message));
        }
        let slot = (self.tail % self.capacity) as usize;
        self.backing[slot] = message;
        self.tail = self.tail.wrapping_add(1);
        Ok(())
    }

    /// Dequeues the oldest message (transfer-once).
    ///
    /// The message moves out of the queue into the caller; the slot
    /// it leaves is dead storage until a later push overwrites it.
    // CEP:ID: CS-d285
    // CEP:WHAT: Dequeues the oldest message by advancing the head counter, moving the message out of the queue to the caller.
    // CEP:WHY: design.md 12.4 receive path: FIFO order must be exact (the head counter is the only dequeue position) and the empty path must be a typed rejection with zero mutation, which the head-only advance guarantees.
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(QueueEmpty) at occupancy zero, with state unchanged.
    // CEP:ASSUMES: Single-owner queue; the popped slot is dead storage until overwritten.
    // CEP:COST: O(1); one occupancy test, one modular slot read, one wrapping increment.
    // CEP:EVIDENCE: test_queue_empty_rejects_recv_and_peek; proof_send_recv_fifo_conservation, proof_capacity_exactness, proof_message_transfer_once.
    // CEP:SECURITY: Only the gate-authorized receiver reaches this path (gate.rs); no state is disclosed on rejection.
    pub fn pop(&mut self) -> Result<Message, IpcError> {
        if self.tail == self.head {
            return Err(IpcError::QueueEmpty);
        }
        let slot = (self.head % self.capacity) as usize;
        let message = self.backing[slot];
        self.head = self.head.wrapping_add(1);
        Ok(message)
    }

    /// Inspects the oldest message without transferring it.
    ///
    /// The returned value is a copy; the queue keeps its message (a
    /// later pop delivers it). Read-only, so no mutation is possible.
    // CEP:ID: CS-d286
    // CEP:WHAT: Inspects the oldest message without transferring it, returning a copy of the head slot.
    // CEP:WHY: design.md 12.4 receive path needs a non-consuming inspection (poll-style receivers decide whether to block later, ticket CEP-149), and the copy semantics keep the transfer-once contract unbroken.
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(QueueEmpty) at occupancy zero; no mutation on any path.
    // CEP:ASSUMES: The copy is a read-only witness; the authoritative delivery is pop.
    // CEP:COST: O(1); one occupancy test, one modular slot read.
    // CEP:EVIDENCE: test_queue_empty_rejects_recv_and_peek; FIFO asserts across tests/ipc_tests.rs.
    // CEP:SECURITY: Read-only accessor; exposes the head message only (TM-2 payloads are opaque).
    pub fn peek(&self) -> Result<Message, IpcError> {
        if self.tail == self.head {
            return Err(IpcError::QueueEmpty);
        }
        let slot = (self.head % self.capacity) as usize;
        Ok(self.backing[slot])
    }
}
