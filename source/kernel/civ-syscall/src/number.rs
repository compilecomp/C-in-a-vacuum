// CEP:FILE: source/kernel/civ-syscall/src/number.rs
// CEP:WHAT: The syscall number registry: the closed set of eleven modeled operations with their stable numbers and wire arities, the Nr newtype over the raw u64 number, and the typed classification of every u64 into a known operation code or the Unknown class.
// CEP:WHY: design.md 12.4 makes the system-call ABI a required application interface and the registry is its first gate: a closed number table with a typed unknown arm means an untrusted number (threat model TM-2) can never reach argument validation or a kernel operation as anything but a classified, fail-closed rejection.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: classification is total over the full u64 domain and never panics: known numbers decode to Op codes, every other value decodes to NrClass::Unknown, which dispatch maps to the typed SyscallError::UnknownNumber; there is no input that escapes classification.
// CEP:ASSUMES: The registry numbers are part of the stable user ABI (design.md 12.4): they are sequential from one and never renumbered; the compatibility policy for future numbers and retirement is ticket CEP-148; the modeled operation list is closed (eleven operations) and each operation's arity is at most the four-word argument window of CallerArgs.
// CEP:COST: O(1) per classification: one match against the registry constants, no loops, no memory access beyond the input word; the Op type is a Copy fieldless enum.
// CEP:EVIDENCE: registry and classification assertions across source/kernel/civ-syscall/tests/syscall_tests.rs; Kani harness proof_dispatch_unknown_total over the full symbolic u64 space in source/kernel/civ-syscall/src/proofs.rs.
// CEP:SECURITY: The number is the first untrusted field of every request (threat model TM-2: malicious caller with arbitrary syscall numbers); the registry is the authority, not the caller's claim.

//! The syscall number registry and its typed classification.

/// Syscall number of `Op::Read`: read bytes from a descriptor.
pub const NR_READ: u64 = 1;
/// Syscall number of `Op::Write`: write bytes to a descriptor.
pub const NR_WRITE: u64 = 2;
/// Syscall number of `Op::Open`: open a path into a descriptor.
pub const NR_OPEN: u64 = 3;
/// Syscall number of `Op::Close`: close a descriptor.
pub const NR_CLOSE: u64 = 4;
/// Syscall number of `Op::MapMemory`: map a page range into the caller.
pub const NR_MAP_MEMORY: u64 = 5;
/// Syscall number of `Op::UnmapMemory`: unmap a page range.
pub const NR_UNMAP_MEMORY: u64 = 6;
/// Syscall number of `Op::Spawn`: spawn a process.
pub const NR_SPAWN: u64 = 7;
/// Syscall number of `Op::Exit`: exit the calling process.
pub const NR_EXIT: u64 = 8;
/// Syscall number of `Op::SendIpc`: send a message on a channel.
pub const NR_SEND_IPC: u64 = 9;
/// Syscall number of `Op::RecvIpc`: receive a message from a channel.
pub const NR_RECV_IPC: u64 = 10;
/// Syscall number of `Op::Yield`: yield the scheduler quantum.
pub const NR_YIELD: u64 = 11;
/// The highest allocated number: every u64 above this classifies as
/// Unknown.
// CEP:WHAT: The registry ceiling constant bounding the allocated number range.
// CEP:WHY: One named constant keeps the closed-set boundary explicit at the classification site instead of a scattered literal (standards Law 7) and records where the ABI may grow under ticket CEP-148.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Equal to the number of the last allocated operation; growing the registry under the CEP-148 compatibility policy moves this ceiling with the new entry.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: unknown-number assertions in tests/syscall_tests.rs; Kani harness proof_dispatch_unknown_total.
pub const NR_LAST: u64 = NR_YIELD;

/// The wire arity of `Op::Yield`: no argument words.
const ARITY_YIELD: u32 = 0;
/// The wire arity of one-word operations (`Close`, `Exit`).
const ARITY_ONE: u32 = 1;
/// The wire arity of two-word operations (`MapMemory`, `UnmapMemory`,
/// `Spawn`).
const ARITY_TWO: u32 = 2;
/// The wire arity of three-word operations (`Read`, `Write`, `Open`,
/// `SendIpc`, `RecvIpc`).
const ARITY_THREE: u32 = 3;

/// One modeled kernel operation of the syscall registry.
///
/// The set is closed: eleven operations, numbered `NR_READ` through
/// `NR_YIELD`. Each operation fixes its wire arity (the exact count of
/// argument words `CallerArgs` must present) and the capability class
/// `gate::OpCapability` its dispatch requires. The registry never
/// grows implicitly: a new operation is an ABI change under the
/// versioning policy of ticket CEP-148 (design.md 12.4).
// CEP:WHAT: The closed operation set of the syscall registry.
// CEP:WHY: design.md 12.4 requires the system-call ABI to name its operations; a closed Copy enum makes the set exhaustive at every match site so no unclassified operation can exist (standards Law 6 bounded failure).
// CEP:STATUS: complete
// CEP:FAILURE: none; the type is total data with total methods.
// CEP:ASSUMES: The variant set mirrors the registry constants one-to-one; arities are at most the four-word CallerArgs window.
// CEP:COST: O(1) per method; fieldless Copy enum, no state.
// CEP:EVIDENCE: arity rejections in tests/syscall_tests.rs; classification assertions in the same matrix and in proof_dispatch_unknown_total.
// CEP:SECURITY: The op code is derived only from the registry match, never from caller data beyond the number itself (threat model TM-2).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    /// Read bytes from a descriptor into a caller buffer.
    Read,
    /// Write bytes from a caller buffer to a descriptor.
    Write,
    /// Open a path into a new descriptor.
    Open,
    /// Close a descriptor.
    Close,
    /// Map a page range into the caller's address space.
    MapMemory,
    /// Unmap a page range from the caller's address space.
    UnmapMemory,
    /// Spawn a process from a caller entry table.
    Spawn,
    /// Exit the calling process with a code.
    Exit,
    /// Send a message on an IPC channel.
    SendIpc,
    /// Receive a message from an IPC channel.
    RecvIpc,
    /// Yield the scheduler quantum voluntarily.
    Yield,
}

impl Op {
    /// Decodes a raw number into an operation code.
    ///
    /// Returns `Some(op)` exactly for the eleven registry numbers and
    /// `None` for every other u64; the caller maps `None` to the typed
    /// unknown classification.
    // CEP:WHAT: Decodes a raw u64 syscall number against the registry constants.
    // CEP:WHY: The dispatcher needs the number-to-operation mapping as one total function so no number skips the registry (design.md 12.4 ABI; threat model TM-2).
    // CEP:STATUS: complete
    // CEP:FAILURE: returns None for every unallocated u64 instead of panicking; the None arm is the fail-closed path.
    // CEP:ASSUMES: The registry constants are the ABI-stable numbers (ticket CEP-148 owns changes).
    // CEP:COST: O(1); one match, no loops.
    // CEP:EVIDENCE: unknown-number assertions in tests/syscall_tests.rs; Kani harness proof_dispatch_unknown_total over the full symbolic u64 space.
    pub const fn from_u64(raw: u64) -> Option<Op> {
        match raw {
            NR_READ => Some(Op::Read),
            NR_WRITE => Some(Op::Write),
            NR_OPEN => Some(Op::Open),
            NR_CLOSE => Some(Op::Close),
            NR_MAP_MEMORY => Some(Op::MapMemory),
            NR_UNMAP_MEMORY => Some(Op::UnmapMemory),
            NR_SPAWN => Some(Op::Spawn),
            NR_EXIT => Some(Op::Exit),
            NR_SEND_IPC => Some(Op::SendIpc),
            NR_RECV_IPC => Some(Op::RecvIpc),
            NR_YIELD => Some(Op::Yield),
            _ => None,
        }
    }

    /// The registry number of this operation.
    // CEP:WHAT: Returns the ABI number of an operation code.
    // CEP:WHY: Tests and the integration audit need the inverse of from_u64 to keep the registry table pinned in both directions.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the closed variant set.
    // CEP:ASSUMES: One-to-one with from_u64.
    // CEP:COST: O(1); one match.
    // CEP:EVIDENCE: round-trip assertions in tests/syscall_tests.rs.
    pub const fn to_nr(self) -> u64 {
        match self {
            Op::Read => NR_READ,
            Op::Write => NR_WRITE,
            Op::Open => NR_OPEN,
            Op::Close => NR_CLOSE,
            Op::MapMemory => NR_MAP_MEMORY,
            Op::UnmapMemory => NR_UNMAP_MEMORY,
            Op::Spawn => NR_SPAWN,
            Op::Exit => NR_EXIT,
            Op::SendIpc => NR_SEND_IPC,
            Op::RecvIpc => NR_RECV_IPC,
            Op::Yield => NR_YIELD,
        }
    }

    /// The exact argument word count this operation requires.
    ///
    /// `dispatch` rejects any request whose `word_count` differs; the
    /// arity table is part of the stable ABI.
    // CEP:WHAT: Returns the wire arity of an operation.
    // CEP:WHY: design.md 12.4 ABI discipline: each operation's register window is fixed, and the argument validator needs the exact expected count to reject both short and long argument lists as BadArity (threat model TM-2).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the closed variant set.
    // CEP:ASSUMES: Arity is a per-operation constant of the modeled ABI (ticket CEP-148 owns any change).
    // CEP:COST: O(1); one match.
    // CEP:EVIDENCE: arity rejection assertions in tests/syscall_tests.rs.
    pub const fn arity(self) -> u32 {
        match self {
            Op::Read | Op::Write | Op::Open | Op::SendIpc | Op::RecvIpc => ARITY_THREE,
            Op::MapMemory | Op::UnmapMemory | Op::Spawn => ARITY_TWO,
            Op::Close | Op::Exit => ARITY_ONE,
            Op::Yield => ARITY_YIELD,
        }
    }
}

/// The typed classification of a syscall number.
///
/// `Known` carries the operation code; `Unknown` is the typed arm for
/// every u64 outside the registry, which `dispatch` maps to
/// `SyscallError::UnknownNumber`.
// CEP:WHAT: The classification result type of the number registry.
// CEP:WHY: A typed Unknown arm keeps unallocated numbers inside the error taxonomy instead of a panic or a silent fallthrough (standards Law 6).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type.
// CEP:ASSUMES: The Known arm is only constructible from a registry number.
// CEP:COST: O(1); Copy enum.
// CEP:EVIDENCE: classification assertions in tests/syscall_tests.rs and proof_dispatch_unknown_total.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum NrClass {
    /// The number is allocated to this operation.
    Known(Op),
    /// The number is outside the closed registry.
    Unknown,
}

/// A raw syscall number: an opaque u64 straight from the entry gate.
///
/// The value is untrusted (threat model TM-2). The only way to turn it
/// into an operation code is `classify`, which is total.
// CEP:WHAT: The newtype over the raw u64 syscall number.
// CEP:WHY: Wrapping the raw word marks the trust boundary: everything outside this type is a classified operation, and the number cannot be used as an index or authority anywhere else (design.md 12.4; CIV-REQ-009).
// CEP:STATUS: complete
// CEP:FAILURE: none; the type has no failure paths and every method is total.
// CEP:ASSUMES: The raw value comes from the ring-0 entry (ticket CEP-146) and is unconstrained.
// CEP:COST: O(1) per method; Copy type with one u64 of state.
// CEP:EVIDENCE: construction and classification across tests/syscall_tests.rs; proof_dispatch_unknown_total.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct Nr {
    raw: u64,
}

impl Nr {
    /// Wraps a raw number value.
    // CEP:WHAT: Constructs a number value from the raw u64.
    // CEP:WHY: The entry gate (ticket CEP-146) hands over the raw register; a const constructor marks that boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all u64.
    // CEP:ASSUMES: The value is the raw syscall number register.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: construction across tests/syscall_tests.rs.
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self { raw }
    }

    /// The raw number value.
    // CEP:WHAT: Returns the raw u64 number.
    // CEP:WHY: Error reporting and audit logging need the wire form of the rejected number; one accessor marks where the opaque value becomes raw again.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: UnknownNumber payload assertions in tests/syscall_tests.rs.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.raw
    }

    /// Classifies the number against the closed registry.
    ///
    /// Total over the full u64 domain: registry numbers classify as
    /// `NrClass::Known`, every other value as `NrClass::Unknown`. This
    /// is the only path from a raw number to an operation code, so an
    /// unallocated number can never become an operation.
    // CEP:ID: CS-d241
    // CEP:WHAT: Classifies a raw syscall number into the typed Known/Unknown classes.
    // CEP:WHY: design.md 12.4 makes the number table the ABI's first contract and threat model TM-2 makes the number untrusted; one total classifier (Kani harness proof_dispatch_unknown_total over the full symbolic u64 space) replaces per-caller decoding that could panic or default-open on unallocated numbers.
    // CEP:STATUS: complete
    // CEP:FAILURE: never fails: the function is total over all u64 and the unknown arm is the typed NrClass::Unknown, which dispatch converts to SyscallError::UnknownNumber before any argument is inspected.
    // CEP:ASSUMES: The registry constants are the stable ABI numbers; classification order is irrelevant because the numbers are unique.
    // CEP:COST: O(1); one delegated registry match, no loops, no allocation.
    // CEP:EVIDENCE: classification matrix in tests/syscall_tests.rs; Kani harness proof_dispatch_unknown_total.
    // CEP:SECURITY: Pure function of the untrusted number; no state is consulted and nothing beyond the classification is disclosed (CIV-REQ-009).
    #[inline]
    pub const fn classify(self) -> NrClass {
        match Op::from_u64(self.raw) {
            Some(op) => NrClass::Known(op),
            None => NrClass::Unknown,
        }
    }
}
