// CEP:FILE: source/kernel/civ-syscall/src/gate.rs
// CEP:WHAT: The capability gate: the per-operation capability classes, the handle packing constants, and the total check that decides one presented token against the caller-scoped capability view with typed denials for missing, wrong-class, and stale tokens.
// CEP:WHY: design.md 9.1 makes capability validation a required authority protection and design.md 3.2 makes the per-process capability table the caller-scoped authority source; threat model TM-3 (capability forgery: any bit pattern presented as a handle) requires the gate to allow exactly the tokens that decode to a live slot of the required class with the current generation, and nothing else.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: check is total over the full u64 token space and every u64 either passes the exact live-match test or returns CapabilityMissing or CapabilityStale; never a panic; the view is borrowed immutably so no denial path can mutate the capability set.
// CEP:ASSUMES: The view is the caller-scoped capability table window maintained by the process manager (design.md 3.2, ticket CEP-147): entry index equals slot index, entries carry their live generation, generations mint from one so the packed live handle of slot zero is never the null token, and the set is trusted kernel state; the token is untrusted (threat model TM-2/TM-3).
// CEP:COST: O(1) per check: null-token compare, one slot decode, one bounds-checked slice access, class compare, generation compare; no loops, no allocation.
// CEP:EVIDENCE: missing/wrong-class/stale denial matrix in source/kernel/civ-syscall/tests/syscall_tests.rs; Kani harness proof_capability_gate_no_bypass over the full symbolic u64 token space with a symbolic operation.
// CEP:SECURITY: The token is a guessable bit pattern and never an authority by itself (threat model TM-3); the view is the only authority consulted.

//! The capability gate of the syscall dispatch model.

use crate::error::SyscallError;
use crate::number::Op;

/// The null capability token: presented when the caller holds no
/// capability for the operation.
// CEP:WHAT: The null token constant.
// CEP:WHY: Threat model TM-2 lists "no token" as a denial cause that must be typed; the null value is checked first so a zero word can never decode into slot zero and pass as a handle.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: No live entry packs to zero because generations mint from one (the process-manager table contract, design.md 3.2).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: null-token denial assertions in tests/syscall_tests.rs.
pub const TOKEN_NONE: u64 = 0;

/// The slot-index mask of the handle packing: the low thirty-two bits.
// CEP:WHAT: The handle slot mask constant.
// CEP:WHY: The handle layout (slot low half, generation high half) is the encoding the gate decodes; one named mask keeps the layout a documented fact (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Slots fit u32.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: handle packing assertions in tests/syscall_tests.rs.
pub const HANDLE_SLOT_MASK: u64 = 0xFFFF_FFFF;

/// The generation shift of the handle packing: thirty-two bits.
// CEP:WHAT: The handle generation shift constant.
// CEP:WHY: Named shift keeps the decode sites from carrying a literal; the layout matches the civ-proc packed-handle pattern (generation isolation, threat model TM-3 residual notes).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Generations fit u32.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: handle packing assertions in tests/syscall_tests.rs.
pub const HANDLE_GEN_SHIFT: u32 = 32;

/// The capability class one syscall operation's dispatch requires.
///
/// Each operation of the registry requires exactly one class; the
/// mapping is total and fixed by `Op::required_capability`.
// CEP:WHAT: The per-operation capability class set.
// CEP:WHY: design.md 9.1 capability validation is class-based: the gate must derive the required class from the operation, never from the caller's claim (threat model TM-2), and a closed enum makes the class set exhaustive at every match site.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type is total data.
// CEP:ASSUMES: One class per operation; the class set may only grow with the registry under the CEP-148 ABI policy.
// CEP:COST: O(1) per comparison; fieldless Copy enum.
// CEP:EVIDENCE: class-mismatch denial assertions in the capability matrix of tests/syscall_tests.rs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum OpCapability {
    /// Required by `Op::Read`.
    FsRead,
    /// Required by `Op::Write`.
    FsWrite,
    /// Required by `Op::Open`.
    FsOpen,
    /// Required by `Op::Close`.
    FsClose,
    /// Required by `Op::MapMemory`.
    MemMap,
    /// Required by `Op::UnmapMemory`.
    MemUnmap,
    /// Required by `Op::Spawn`.
    ProcSpawn,
    /// Required by `Op::Exit`.
    ProcExit,
    /// Required by `Op::SendIpc`.
    IpcSend,
    /// Required by `Op::RecvIpc`.
    IpcRecv,
    /// Required by `Op::Yield`.
    SchedYield,
}

impl Op {
    /// The capability class this operation's dispatch requires.
    ///
    /// Derived from the operation code only: a caller can never
    /// present or imply a requirement.
    // CEP:WHAT: Derives the required capability class from an operation code.
    // CEP:WHY: design.md 9.1 requires the authority check to be kernel-derived; centralizing the table in one total match keeps the class assignment auditable and complete over the closed operation set.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the closed variant set.
    // CEP:ASSUMES: One class per operation, fixed by the ABI.
    // CEP:COST: O(1); one match.
    // CEP:EVIDENCE: class assertions in tests/syscall_tests.rs.
    // CEP:SECURITY: The requirement is kernel-owned; callers cannot influence it (threat model TM-2).
    pub const fn required_capability(self) -> OpCapability {
        match self {
            Op::Read => OpCapability::FsRead,
            Op::Write => OpCapability::FsWrite,
            Op::Open => OpCapability::FsOpen,
            Op::Close => OpCapability::FsClose,
            Op::MapMemory => OpCapability::MemMap,
            Op::UnmapMemory => OpCapability::MemUnmap,
            Op::Spawn => OpCapability::ProcSpawn,
            Op::Exit => OpCapability::ProcExit,
            Op::SendIpc => OpCapability::IpcSend,
            Op::RecvIpc => OpCapability::IpcRecv,
            Op::Yield => OpCapability::SchedYield,
        }
    }
}

/// Packs a slot index and generation into one handle value.
// CEP:ID: CS-d247
// CEP:WHAT: Encodes (slot, generation) into the u64 handle layout.
// CEP:WHY: The gate decodes tokens against the same layout the capability table mints (the civ-proc packed-handle pattern, design.md 3.2); one encoding function with the named shift and mask keeps mint and decode sites from drifting apart.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over all (u32, u32) pairs and injective on them.
// CEP:ASSUMES: Slot and generation fit u32 (the layout's contract).
// CEP:COST: O(1); one shift, one or.
// CEP:EVIDENCE: packing round-trip assertions in tests/syscall_tests.rs and the gate harness.
#[inline]
pub const fn pack_handle(slot: u32, generation: u32) -> u64 {
    ((generation as u64) << HANDLE_GEN_SHIFT) | (slot as u64)
}

/// Decodes the slot index of a handle value.
// CEP:WHAT: Extracts the slot index from a token.
// CEP:WHY: The gate addresses the view by slot; the decode is the untrusted half of the check.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over all u64.
// CEP:ASSUMES: The handle layout.
// CEP:COST: O(1); one mask.
// CEP:EVIDENCE: round-trip assertions in tests/syscall_tests.rs.
#[inline]
pub const fn handle_slot(token: u64) -> u32 {
    (token & HANDLE_SLOT_MASK) as u32
}

/// Decodes the generation of a handle value.
// CEP:WHAT: Extracts the generation from a token.
// CEP:WHY: The gate compares the presented generation against the slot's live generation; the decode is the untrusted half of the check.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over all u64.
// CEP:ASSUMES: The handle layout.
// CEP:COST: O(1); one shift.
// CEP:EVIDENCE: round-trip assertions in tests/syscall_tests.rs.
#[inline]
pub const fn handle_generation(token: u64) -> u32 {
    (token >> HANDLE_GEN_SHIFT) as u32
}

/// One live capability of the caller's view: the class held in the
/// slot plus the slot's live generation.
// CEP:WHAT: The view entry structure.
// CEP:WHY: The gate needs the (class, generation) pair per slot to decide tokens; the entry's index in the view is the slot index, so the live handle of the entry is pack(index, generation).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data.
// CEP:ASSUMES: Kernel-trusted state maintained by the process manager (design.md 3.2); generations mint from one.
// CEP:COST: Copy type of one enum word and one u32.
// CEP:EVIDENCE: view construction across tests/syscall_tests.rs and the gate harness.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CapEntry {
    /// The capability class held in this slot.
    pub class: OpCapability,
    /// The slot's live generation.
    pub generation: u32,
}

/// The caller-scoped capability set: a bounded view of the caller's
/// capability table slots, one entry per slot.
///
/// The view is kernel-trusted (the process manager, design.md 3.2,
/// refreshes it; ticket CEP-147 owns the wiring) and is only ever
/// borrowed immutably by the gate, so a denial path cannot mutate it.
// CEP:WHAT: The caller capability view over a caller-provided slot slice.
// CEP:WHY: design.md 3.2's process capability table is per-process kernel state; a borrowed slice models the caller-scoped window with zero allocation and lifetime-enforced read-only access, which is the no-state-mutation half of the gate's contract.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type's methods are total.
// CEP:ASSUMES: Entry index equals slot index; the slice is at most the process's slot count (bounded per design.md 3.2).
// CEP:COST: O(1) per method; one bounds-checked slice access.
// CEP:EVIDENCE: view access assertions in tests/syscall_tests.rs; snapshot-equality assertions in proof_capability_gate_no_bypass.
// CEP:SECURITY: The view is the trusted authority half of the gate; the token is the untrusted half (threat model TM-3).
#[derive(Copy, Clone, Debug)]
pub struct CapabilityView<'a> {
    entries: &'a [CapEntry],
}

impl<'a> CapabilityView<'a> {
    /// Builds a view over a slot slice.
    // CEP:WHAT: Constructs the capability view from the caller-provided slot slice.
    // CEP:WHY: The integration (ticket CEP-147) hands the process's capability window to the gate; a const constructor marks the trusted boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over any slice (the empty slice is a legal caller with no capabilities).
    // CEP:ASSUMES: The slice is the caller's slot table in slot order.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: construction across tests/syscall_tests.rs.
    #[inline]
    pub const fn from_entries(entries: &'a [CapEntry]) -> Self {
        Self { entries }
    }

    /// The number of slots in the view.
    // CEP:WHAT: Returns the view's slot count.
    // CEP:WHY: Slot-decode bounds checks and audit reporting need the window size.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: bounds assertions in tests/syscall_tests.rs.
    #[inline]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// True exactly for the empty view (a caller with no capabilities).
    // CEP:WHAT: Reports the empty-view case.
    // CEP:WHY: The len accessor contract needs its is_empty counterpart; the empty view is also the documented legal caller with no capabilities, so the predicate is semantic, not boilerplate.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: empty-view denial assertions in proof_dispatch_unknown_total.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry of one slot, if the slot is inside the view.
    // CEP:WHAT: Bounds-checked slot lookup.
    // CEP:WHY: The token's decoded slot is untrusted (threat model TM-3); every access goes through this bounds check so a forged slot cannot index outside the caller's table.
    // CEP:STATUS: complete
    // CEP:FAILURE: returns None for slots at or beyond the view length instead of indexing.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one slice get.
    // CEP:EVIDENCE: out-of-range slot denial assertions in tests/syscall_tests.rs.
    #[inline]
    pub fn entry_at(&self, slot: usize) -> Option<&CapEntry> {
        self.entries.get(slot)
    }

    /// The live packed handle of one slot, if the slot is inside the
    /// view.
    // CEP:WHAT: Mints the live handle value of a view slot.
    // CEP:WHY: Tests and the integration audit need the exact token a live slot accepts; the value is pack(slot, entry.generation) by the layout contract.
    // CEP:STATUS: complete
    // CEP:FAILURE: returns None for slots at or beyond the view length.
    // CEP:ASSUMES: The view length fits u32 (process slot counts are small per design.md 3.2).
    // CEP:COST: O(1); one get plus one pack.
    // CEP:EVIDENCE: live-handle assertions in tests/syscall_tests.rs.
    #[inline]
    pub fn live_handle(&self, slot: usize) -> Option<u64> {
        self.entry_at(slot)
            .map(|entry| pack_handle(slot as u32, entry.generation))
    }
}

/// Decides one presented token against the view for one operation.
///
/// The documented decision order: the null token denies as
/// `CapabilityMissing` before any decoding; a slot outside the view
/// denies as `CapabilityMissing`; a slot whose class is not the
/// operation's required class denies as `CapabilityMissing`; a slot of
/// the right class whose presented generation is not the live one
/// denies as `CapabilityStale`. Everything else (the exact live
/// (class, generation) match) passes.
// CEP:ID: CS-d246
// CEP:WHAT: Runs the capability gate for one (operation, token, view) triple.
// CEP:WHY: design.md 9.1 capability validation and threat model TM-3 (forged or stale handles) require the entry gate to consult the caller's capability set and allow exactly the live (class, generation) matches; the Kani harness proof_capability_gate_no_bypass proves the exact iff over the full symbolic u64 token space with a symbolic operation and that no denial mutates the view.
// CEP:STATUS: complete
// CEP:FAILURE: returns CapabilityMissing or CapabilityStale per the documented order; never panics; the view is immutable so no decision path has state to mutate.
// CEP:ASSUMES: The view is trusted kernel state (design.md 3.2); the token is untrusted (threat model TM-2, TM-3); the required class is derived from the operation, not the token.
// CEP:COST: O(1); null compare, slot decode, bounds-checked access, two field compares; no loops, no allocation.
// CEP:EVIDENCE: denial matrix in tests/syscall_tests.rs; Kani harness proof_capability_gate_no_bypass.
// CEP:SECURITY: The gate is the authority boundary: a token is only a claim, and the check is the whole authority decision (threat model TM-3; design.md 21 capability integrity).
pub fn check(op: Op, token: u64, view: &CapabilityView) -> Result<(), SyscallError> {
    if token == TOKEN_NONE {
        return Err(SyscallError::CapabilityMissing);
    }
    let slot = handle_slot(token) as usize;
    let entry = match view.entry_at(slot) {
        Some(entry) => entry,
        None => return Err(SyscallError::CapabilityMissing),
    };
    if entry.class != op.required_capability() {
        return Err(SyscallError::CapabilityMissing);
    }
    if entry.generation != handle_generation(token) {
        return Err(SyscallError::CapabilityStale);
    }
    Ok(())
}
