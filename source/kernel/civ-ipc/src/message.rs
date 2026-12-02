// CEP:FILE: source/kernel/civ-ipc/src/message.rs
// CEP:WHAT: The fixed-shape IPC message: one u64 value, one u32 tag, and one u32 aux field, with the documented transfer-once ownership semantics (a message sits in exactly one place: the sender's variable, one queue slot, or the receiver's hands).
// CEP:WHY: design.md 12.4 requires an IPC API and the transfer-once discipline is the kernel's anti-duplication guarantee for inter-process messages (threat model TM-2: message payloads are untrusted data, never interpreted by the transport); a fixed sixteen-byte shape keeps every message register-passable and free of allocation, indirection, or length decoding.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; the structure is data only and every constructor and accessor is total over the full field domains; rejection semantics live in the queue and gate operations that move messages.
// CEP:ASSUMES: The shape is the fixed increment: variable-length payloads and shared-memory transport are ticket CEP-150; the transport attaches no meaning to field values (tag and aux are caller-defined).
// CEP:COST: Copy type of sixteen bytes with no drop glue; construction and field reads are O(1) register moves; no allocation.
// CEP:EVIDENCE: round-trip and exactly-once assertions in source/kernel/civ-ipc/tests/ipc_tests.rs; Kani harnesses proof_send_recv_fifo_conservation and proof_message_transfer_once pin payload equality through the queue.
// CEP:SECURITY: The message carries no authority: payloads are opaque caller data (TM-2), and the capability that authorizes a transfer is the endpoint token in gate.rs, never a message field.
//! The fixed-shape IPC message and its ownership contract.

/// One inter-process message: `value`, `tag`, and `aux`.
///
/// The shape is fixed at sixteen bytes (`u64` value, `u32` tag, `u32`
/// aux, `#[repr(C)]` so the layout is the documented one). The three
/// fields are caller-defined: the transport attaches no meaning to
/// any of them, so a message can carry a scalar, a packed pair of
/// small values, or protocol-defined discriminants without the
/// transport ever interpreting them (variable-length payloads are
/// ticket CEP-150).
///
/// # Ownership semantics (transfer-once)
///
/// A message sits in exactly one place at any time: the sender's
/// variable, exactly one queue slot, or the receiver's variable.
/// `Channel::send` and `MessageQueue::push` take the message by
/// value, so a successful transfer is a move: the sender cannot use
/// the message afterwards (the compiler enforces it) and the queue
/// holds the only copy. Every rejection returns the message value
/// paired with the typed error, so a denied or full send hands the
/// message back and nothing is consumed. `recv` moves the message
/// out of the queue into the caller. No operation duplicates a
/// message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[repr(C)]
pub struct Message {
    /// The primary u64 payload word.
    value: u64,
    /// A caller-defined u32 discriminant.
    tag: u32,
    /// A caller-defined u32 auxiliary word.
    aux: u32,
}

impl Message {
    /// Builds a message from its three payload words.
    ///
    /// Every field value is legal; the message is plain data.
    // CEP:WHAT: Constructs a message from its three payload words.
    // CEP:WHY: The kernel integration boundary (syscall marshalling, driver rings) constructs messages from register arguments; a const constructor keeps the shape decision in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all field values.
    // CEP:ASSUMES: Field semantics are caller-defined; the transport does not interpret them.
    // CEP:COST: O(1); three register moves, no allocation.
    // CEP:EVIDENCE: construction across the test matrix in tests/ipc_tests.rs; payload equality asserts in the Kani harnesses.
    #[inline]
    pub const fn new(value: u64, tag: u32, aux: u32) -> Self {
        Self { value, tag, aux }
    }

    /// The primary u64 payload word.
    // CEP:WHAT: Returns the primary u64 payload word.
    // CEP:WHY: Logging, persistence, and the receiver side need the wire form of the word; one accessor keeps the field private otherwise.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: field assertions across tests/ipc_tests.rs.
    #[inline]
    pub const fn value(self) -> u64 {
        self.value
    }

    /// The caller-defined u32 tag word.
    // CEP:WHAT: Returns the caller-defined u32 tag word.
    // CEP:WHY: Receivers dispatch on the tag; one accessor keeps the field private otherwise.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The tag's meaning is a protocol contract outside this crate.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: field assertions across tests/ipc_tests.rs.
    #[inline]
    pub const fn tag(self) -> u32 {
        self.tag
    }

    /// The caller-defined u32 auxiliary word.
    // CEP:WHAT: Returns the caller-defined u32 auxiliary word.
    // CEP:WHY: Pairs and small structs travel in tag/aux without length decoding (the fixed shape is the anti-parse boundary); one accessor keeps the field private otherwise.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The aux word's meaning is a protocol contract outside this crate.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: field assertions across tests/ipc_tests.rs.
    #[inline]
    pub const fn aux(self) -> u32 {
        self.aux
    }
}
