// CEP:FILE: source/kernel/civ-vfs/src/fd.rs
// CEP:WHAT: The file-descriptor table: OpenMode flags, the opaque FdHandle packing a u32 slot index and u16 generation with a zero tag field, the occupancy slots with vacancy-advancing generations, the fail-closed open/lookup/close operations, and the state witness for transactionality evidence.
// CEP:WHY: design.md 6.2 names the file descriptor table and file handle manager as VFS framework components; the generational encoding (the civ-proc and civ-capability pattern) makes a stale or forged handle fail closed with a typed error instead of aliasing a live descriptor (threat model TM-3: handle forgery), and vacancy-advancing generations make descriptor reuse safe.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: open returns FdTableFull; lookup and close return FdForged (nonzero tag bits or an index outside the table) or FdStale (vacant slot or generation mismatch); rejected operations leave the table byte-identical; no panic on any u64 presented as a handle.
// CEP:ASSUMES: Single-owner table (not Sync/Send beyond the structure's autotraits); the u16 generation wraps after 65536 closes of one slot, after which a pre-wrap handle can alias a reallocated slot (recorded residual, mirroring the timer-identifier residual of civ-time); node indices are stored opaquely and were validated upstream by the resolver.
// CEP:COST: open is O(FD_TABLE_MAX) first-fit; lookup and close are O(1) after validation; state is O(FD_TABLE_MAX).
// CEP:EVIDENCE: Kani harness proof_fd_generation_isolation (full symbolic u64 handle space over a small table: forged and stale rejection without mutation, valid handles resolving to the exact slot, generation advancement on vacancy); the descriptor matrix in tests/vfs_table_tests.rs.
// CEP:SECURITY: Handles are unforgeable-by-guessing in the modeled encoding (TM-3): a handle is valid only when the tag field is zero, the index is in range, the slot is occupied, and the generation matches the slot's live generation; every other u64 fails closed without side effects.

//! The generational file-descriptor table.

use crate::error::VfsError;

/// The descriptor capacity bound.
// CEP:WHAT: The descriptor table capacity constant.
// CEP:WHY: Fixed arrays replace allocation; the bound is the FdTableFull ceiling and the proof's small-table mask.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: A model bound sized for a kernel task's early descriptor set.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the FdTableFull arm in test_fd_forge_and_stale_handles_fail_closed.
pub const FD_TABLE_MAX: usize = 16;

/// The read open-mode bit.
// CEP:WHAT: The read mode bit constant.
// CEP:WHY: Mode flags are bit-validated at the gate; named bits keep the arithmetic inspectable.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: mode gate assertions across the tests.
pub const OPEN_READ_BIT: u8 = 1 << 0;

/// The write open-mode bit.
// CEP:WHAT: The write mode bit constant.
// CEP:WHY: Write mode is the read-only mount gate's rejection trigger.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the ReadOnlyMount arm.
pub const OPEN_WRITE_BIT: u8 = 1 << 1;

/// The execute open-mode bit.
// CEP:WHAT: The execute mode bit constant.
// CEP:WHY: Execute mode is the no-exec mount gate's rejection trigger and the execute permission arm's input.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the NoExecMount arm.
pub const OPEN_EXEC_BIT: u8 = 1 << 2;

/// The shift placing the generation above the index field.
// CEP:WHAT: The handle packing generation shift constant.
// CEP:WHY: The encoding (index in the low bits, generation above it, a zero tag above that) is defined by named shifts in one place (Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The tag field above the generation must be zero on every minted handle.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: handle round-trip assertions; Kani harness proof_fd_generation_isolation.
pub const FD_GENERATION_SHIFT: u32 = 32;

/// The shift placing the tag field above the generation.
// CEP:WHAT: The handle packing tag shift constant.
// CEP:WHY: Bits 48 and above are the forgery-detecting tag field: any nonzero value there fails closed as FdForged.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: the FdForged tag arm in the tests and the proof.
pub const FD_TAG_SHIFT: u32 = 48;

/// The open-mode flags: read, write, execute.
///
/// Bits above the three mode bits are dropped by `from_bits`
/// (documented truncation: unnamed bits are future extensions,
/// design.md 0.3).
// CEP:WHAT: The open-mode bitset newtype.
// CEP:WHY: design.md 6.2's file handle manager opens descriptors with mode flags; a masked newtype keeps the flags typed and the mount and permission gates reading named bits.
// CEP:STATUS: complete
// CEP:FAILURE: none; total type.
// CEP:ASSUMES: Three modeled bits.
// CEP:COST: O(1) per operation.
// CEP:EVIDENCE: mode gate and descriptor tests.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct OpenMode(u8);

impl OpenMode {
    /// The read mode.
    // CEP:WHAT: Constructs the read mode.
    // CEP:WHY: Read is the least-privileged open; scenarios compose modes with from_bits.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: compile-time fold.
    // CEP:EVIDENCE: descriptor scenarios across the tests.
    #[inline]
    pub const fn read() -> Self {
        Self(OPEN_READ_BIT)
    }

    /// The write mode.
    // CEP:WHAT: Constructs the write mode.
    // CEP:WHY: Write opens are the read-only gate's rejection case and the write permission arm's input.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: compile-time fold.
    // CEP:EVIDENCE: the ReadOnlyMount arm.
    #[inline]
    pub const fn write() -> Self {
        Self(OPEN_WRITE_BIT)
    }

    /// The execute mode.
    // CEP:WHAT: Constructs the execute mode.
    // CEP:WHY: Execute opens are the no-exec gate's rejection case and the execute permission arm's input.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: compile-time fold.
    // CEP:EVIDENCE: the NoExecMount arm.
    #[inline]
    pub const fn execute() -> Self {
        Self(OPEN_EXEC_BIT)
    }

    /// Wraps raw bits, dropping bits above the modeled modes.
    // CEP:WHAT: Constructs the mode from raw bits with a documented mask.
    // CEP:WHY: Open requests arrive as caller flags (TM-2); the mask is total and the truncation is the documented contract.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (unnamed bits drop, by documented design).
    // CEP:ASSUMES: Unnamed bits are future extensions, not caller intent.
    // CEP:COST: O(1); one AND.
    // CEP:EVIDENCE: mode round-trip assertions in the permission tests.
    #[inline]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & (OPEN_READ_BIT | OPEN_WRITE_BIT | OPEN_EXEC_BIT))
    }

    /// True when the read bit is set.
    // CEP:WHAT: Reports the read bit.
    // CEP:WHY: The composite permission gate iterates the mode's kinds.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the permission matrix.
    #[inline]
    pub const fn has_read(self) -> bool {
        self.0 & OPEN_READ_BIT != 0
    }

    /// True when the write bit is set.
    // CEP:WHAT: Reports the write bit.
    // CEP:WHY: The mount flag gate and the permission gate read one named bit.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the ReadOnlyMount arm.
    #[inline]
    pub const fn has_write(self) -> bool {
        self.0 & OPEN_WRITE_BIT != 0
    }

    /// True when the execute bit is set.
    // CEP:WHAT: Reports the execute bit.
    // CEP:WHY: The mount flag gate and the permission gate read one named bit.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the NoExecMount arm.
    #[inline]
    pub const fn has_execute(self) -> bool {
        self.0 & OPEN_EXEC_BIT != 0
    }
}

/// An opaque file-descriptor handle.
///
/// The encoding packs the u32 slot index in the low 32 bits, the u16
/// generation above it, and a tag field in the top 16 bits that must be
/// zero on every minted handle (any nonzero tag fails closed as
/// [`VfsError::FdForged`]). Every u64 is a legal *encoding* to present;
/// validity is decided only by the table's generation checks (threat
/// model TM-3).
// CEP:WHAT: The opaque descriptor handle newtype over the packed u64.
// CEP:WHY: design.md 6.2's file handle manager: a register-sized opaque token with a generation stamp makes descriptor reuse fail closed exactly like the capability and process handles (the civ-proc pattern), and the zero tag field makes a large fraction of the u64 space structurally detectable as forged.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type; the table decides validity.
// CEP:ASSUMES: The encoding is validated only at resolution time; the type accepts any packed value by design (the TM-3 adversary model).
// CEP:COST: O(1) pack/unpack; Copy type with no drop glue.
// CEP:EVIDENCE: Kani harness proof_fd_generation_isolation over the full symbolic u64 space; handle round-trip tests.
// CEP:SECURITY: The token carries authority; forging requires the exact (index, generation) pair of a live slot with a zero tag (TM-3).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct FdHandle(u64);

impl FdHandle {
    /// Packs a slot index and generation into a handle.
    // CEP:WHAT: Packs the index and generation into the handle encoding.
    // CEP:WHY: Packing is the only place the encoding is minted, so every handle in the system has a zero tag by construction.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The generation fits u16 (enforced by the slot type).
    // CEP:COST: O(1); one shift and one OR.
    // CEP:EVIDENCE: round-trip assertions; Kani harness proof_fd_generation_isolation.
    #[inline]
    pub const fn pack(slot_index: u32, generation: u16) -> Self {
        Self(((generation as u64) << FD_GENERATION_SHIFT) | (slot_index as u64))
    }

    /// Unpacks a raw value; every u64 is a legal handle encoding.
    // CEP:WHAT: Rebuilds a handle from a raw u64.
    // CEP:WHY: Descriptors cross subsystem boundaries as raw values; one explicit unpacking constructor keeps the boundary marked while the table validates.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function by design.
    // CEP:ASSUMES: The raw value is untrusted (TM-3).
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: the FdForged arms in the tests and the proof.
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw handle value.
    // CEP:WHAT: Returns the raw u64 handle value.
    // CEP:WHY: Transfer and logging need the wire form; the accessor marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: raw equality assertions in the proof.
    #[inline]
    pub const fn as_raw(self) -> u64 {
        self.0
    }

    /// The slot index component.
    // CEP:WHAT: Extracts the slot index from the encoding.
    // CEP:WHY: The table's bounds check needs the index; extraction is defined in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value is unvalidated until the table checks it.
    // CEP:COST: O(1); one truncating cast.
    // CEP:EVIDENCE: the FdForged index arm.
    #[inline]
    pub const fn index(self) -> u32 {
        self.0 as u32
    }

    /// The generation component.
    // CEP:WHAT: Extracts the generation from the encoding.
    // CEP:WHY: The table's staleness check compares it against the slot's live generation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value is unvalidated until the table checks it.
    // CEP:COST: O(1); one shift and a cast.
    // CEP:EVIDENCE: the FdStale generation arm.
    #[inline]
    pub const fn generation(self) -> u16 {
        (self.0 >> FD_GENERATION_SHIFT) as u16
    }

    /// The tag component (zero on every minted handle).
    // CEP:WHAT: Extracts the tag field from the encoding.
    // CEP:WHY: A nonzero tag is the structural forgery signal that fails closed before any table state is read.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value is unvalidated until the table checks it.
    // CEP:COST: O(1); one shift and a cast.
    // CEP:EVIDENCE: the FdForged tag arm in the tests and the proof.
    #[inline]
    pub const fn tag(self) -> u16 {
        (self.0 >> FD_TAG_SHIFT) as u16
    }
}

/// The descriptor a successful lookup returns: node index and mode.
// CEP:WHAT: The lookup result structure.
// CEP:WHY: design.md 6.2's file handle manager: I/O paths consume the descriptor's node and mode; one Copy record keeps the return total.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type produced by the checked lookup.
// CEP:ASSUMES: The node index was validated upstream when the descriptor was opened.
// CEP:COST: O(1); Copy type.
// CEP:EVIDENCE: node equality assertions in the proof and the tests.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FdEntry {
    /// The node index the descriptor was opened on.
    pub node: u32,
    /// The open-mode flags the descriptor carries.
    pub mode: OpenMode,
}

/// One descriptor slot: occupancy, generation, node, and mode.
// CEP:WHAT: The internal descriptor slot structure.
// CEP:WHY: Private fields keep the generation advanceable only through close and the occupancy only through open and close.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type.
// CEP:ASSUMES: Generations are u16 and wrap (recorded residual).
// CEP:COST: O(1); Copy type.
// CEP:EVIDENCE: the descriptor matrix.
// CEP:SECURITY: Slot state is mutable only through the table's checked operations (TM-3).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct FdSlot {
    occupied: bool,
    generation: u16,
    node: u32,
    mode: OpenMode,
}

impl FdSlot {
    /// The vacant slot form (generation zero).
    // CEP:WHAT: Constructs the vacant slot.
    // CEP:WHY: The fresh table starts fully vacant; the constructor is the single canonical zero state.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: compile-time fold.
    // CEP:EVIDENCE: table construction across the tests and the proof.
    const fn vacant() -> Self {
        Self {
            occupied: false,
            generation: 0,
            node: 0,
            mode: OpenMode::from_bits(0),
        }
    }
}

/// The owned state witness: generations, occupancy, nodes, and modes.
// CEP:WHAT: The Copy state witness structure for transactionality evidence.
// CEP:WHY: The no-mutation-on-rejection property compares the full table state before and after an operation; an owned Copy record holds the before-state while the table is mutably borrowed.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type.
// CEP:ASSUMES: Host-side and proof-side comparison only.
// CEP:COST: O(FD_TABLE_MAX) per copy.
// CEP:EVIDENCE: state equality assertions in test_fd_forge_and_stale_handles_fail_closed and proof_fd_generation_isolation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FdState {
    /// The live generation of every slot.
    pub generations: [u16; FD_TABLE_MAX],
    /// The occupancy of every slot.
    pub occupied: [bool; FD_TABLE_MAX],
    /// The node index of every slot.
    pub nodes: [u32; FD_TABLE_MAX],
    /// The open-mode flags of every slot.
    pub modes: [OpenMode; FD_TABLE_MAX],
}

/// The bounded generational descriptor table.
// CEP:WHAT: The descriptor table over a fixed slot array with first-fit open and fail-closed handle validation.
// CEP:WHY: design.md 6.2's descriptor table and handle manager: every mutation passes the generation checks, so a closed descriptor's handle can never alias the slot's next occupant (TM-3), and vacancy-advancing generations make reuse safe.
// CEP:STATUS: complete
// CEP:FAILURE: Typed errors per the file header; rejected operations mutate nothing; no panic on any input.
// CEP:ASSUMES: Single-owner; the node index is opaque here (validated upstream by the resolver).
// CEP:COST: open O(FD_TABLE_MAX) first-fit; lookup and close O(1); state O(FD_TABLE_MAX).
// CEP:EVIDENCE: Kani harness proof_fd_generation_isolation; the descriptor matrix in tests/vfs_table_tests.rs.
// CEP:SECURITY: The generation mechanism is the anti-forgery core (TM-3): stale (wrong generation or vacant) and forged (bad tag or index) handles fail closed without side effects.
#[derive(Clone, Debug)]
pub struct FdTable {
    slots: [FdSlot; FD_TABLE_MAX],
}

impl FdTable {
    /// A fresh, fully vacant table.
    // CEP:WHAT: Constructs the empty descriptor table.
    // CEP:WHY: The caller owns the table lifecycle; the initial state is all-vacant with zero generations.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(FD_TABLE_MAX) initialization.
    // CEP:EVIDENCE: table construction across the tests and the proof.
    pub fn new() -> Self {
        Self {
            slots: [FdSlot::vacant(); FD_TABLE_MAX],
        }
    }

    /// Opens a descriptor on a node index with mode flags.
    ///
    /// The first vacant slot in index order is used (deterministic
    /// first-fit) and the handle packs the slot's *current* generation;
    /// the generation is not advanced here, only by the close that
    /// later vacates the slot.
    // CEP:WHAT: Opens a descriptor and mints its generational handle.
    // CEP:WHY: design.md 6.2's file handle manager: open is the only handle-minting path, so every live handle carries a zero tag and the slot's live generation by construction.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns FdTableFull when no slot is vacant; never panics; the table is unchanged on rejection.
    // CEP:ASSUMES: The node index is opaque caller data validated upstream (the resolver); mode bits are masked by OpenMode.
    // CEP:COST: O(FD_TABLE_MAX) first-fit scan; deterministic in slot order.
    // CEP:EVIDENCE: Kani harness proof_fd_generation_isolation; the descriptor matrix.
    // CEP:SECURITY: Handles are minted, never accepted: the caller cannot influence the generation or tag (TM-3).
    pub fn open(&mut self, node: u32, mode: OpenMode) -> Result<FdHandle, VfsError> {
        for (slot, entry) in self.slots.iter_mut().enumerate() {
            if !entry.occupied {
                entry.occupied = true;
                entry.node = node;
                entry.mode = mode;
                return Ok(FdHandle::pack(slot as u32, entry.generation));
            }
        }
        Err(VfsError::FdTableFull)
    }

    /// Looks a handle up for I/O without mutating the table.
    // CEP:WHAT: Resolves a handle to its descriptor record.
    // CEP:WHY: design.md 6.2's file handle manager: every I/O path resolves the handle first; the same fail-closed validation as close keeps the semantics uniform.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns FdForged or FdStale; the table is not modified on any outcome; never panics.
    // CEP:ASSUMES: The handle is untrusted (TM-3).
    // CEP:COST: O(1) after validation.
    // CEP:EVIDENCE: Kani harness proof_fd_generation_isolation; the descriptor matrix.
    // CEP:SECURITY: Fail-closed handle resolution is the anti-forgery gate for I/O (TM-3).
    pub fn lookup(&self, handle: FdHandle) -> Result<FdEntry, VfsError> {
        let slot = self.resolve_slot(handle)?;
        Ok(FdEntry {
            node: self.slots[slot].node,
            mode: self.slots[slot].mode,
        })
    }

    /// Closes a handle, vacating the slot and advancing its generation.
    ///
    /// Every vacancy advances the generation, so the closed handle and
    /// every earlier handle for that slot fail closed after the close.
    // CEP:WHAT: Closes a live descriptor and advances the slot generation.
    // CEP:WHY: design.md 6.2's descriptor table: closing is the authority-revocation path, and the generation advance is what makes reuse safe against stale handles held elsewhere (TM-3).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns FdForged or FdStale with the table unchanged; never panics.
    // CEP:ASSUMES: The generation wraps at the u16 boundary after 65536 closes of one slot (recorded residual).
    // CEP:COST: O(1) after validation.
    // CEP:EVIDENCE: Kani harness proof_fd_generation_isolation (stale-after-close and reuse assertions); the descriptor matrix.
    // CEP:SECURITY: Revocation fail-closed: only the exact live handle closes the slot (TM-3).
    pub fn close(&mut self, handle: FdHandle) -> Result<(), VfsError> {
        let slot = self.resolve_slot(handle)?;
        self.slots[slot].occupied = false;
        self.slots[slot].generation = self.slots[slot].generation.wrapping_add(1);
        Ok(())
    }

    /// The full state witness for transactionality evidence.
    // CEP:WHAT: Copies the full table state into the owned witness record.
    // CEP:WHY: The no-mutation property needs a comparable before-state while the table is mutably borrowed; the Copy witness holds it.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Evidence use only (tests and proofs).
    // CEP:COST: O(FD_TABLE_MAX).
    // CEP:EVIDENCE: state equality assertions in the tests and proof_fd_generation_isolation.
    pub fn state(&self) -> FdState {
        let mut generations = [0; FD_TABLE_MAX];
        let mut occupied = [false; FD_TABLE_MAX];
        let mut nodes = [0; FD_TABLE_MAX];
        let mut modes = [OpenMode::from_bits(0); FD_TABLE_MAX];
        for slot in 0..FD_TABLE_MAX {
            generations[slot] = self.slots[slot].generation;
            occupied[slot] = self.slots[slot].occupied;
            nodes[slot] = self.slots[slot].node;
            modes[slot] = self.slots[slot].mode;
        }
        FdState {
            generations,
            occupied,
            nodes,
            modes,
        }
    }

    /// Validates a handle against the encoding and the slot state.
    // CEP:WHAT: Decides one handle's structural and generational validity.
    // CEP:WHY: open never validates (it mints); lookup and close share one validation so the fail-closed rules cannot drift apart: nonzero tag or out-of-range index is FdForged, vacancy or generation mismatch is FdStale.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns FdForged or FdStale; never panics; reads no state before the structural checks pass.
    // CEP:ASSUMES: The handle is untrusted (TM-3).
    // CEP:COST: O(1); two structural checks then one slot read and one comparison.
    // CEP:EVIDENCE: Kani harness proof_fd_generation_isolation over the full symbolic u64 space.
    // CEP:SECURITY: The order (tag, index, occupancy, generation) rejects the cheapest forgeries first and never dereferences an unvalidated index (TM-2, TM-3).
    fn resolve_slot(&self, handle: FdHandle) -> Result<usize, VfsError> {
        if handle.tag() != 0 {
            return Err(VfsError::FdForged);
        }
        let index = handle.index() as usize;
        if index >= FD_TABLE_MAX {
            return Err(VfsError::FdForged);
        }
        if !self.slots[index].occupied || self.slots[index].generation != handle.generation() {
            return Err(VfsError::FdStale);
        }
        Ok(index)
    }
}

impl Default for FdTable {
    // CEP:WHAT: Constructs the default (fresh) descriptor table.
    // CEP:WHY: The Default trait keeps the no-argument constructor idiomatic for the type.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; delegates to new.
    // CEP:ASSUMES: none.
    // CEP:COST: same as new.
    // CEP:EVIDENCE: construction across the tests.
    fn default() -> Self {
        Self::new()
    }
}
