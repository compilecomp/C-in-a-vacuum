// CEP:FILE: source/kernel/civ-vmm/src/space.rs
// CEP:WHAT: The address space over the arena at either paging mode: construction with the CR4.LA57-derived PageLevels parameter, 4 KiB mapping and unmapping over the shared walk engine, permission replacement on the covering leaf of any granularity, and the read-only covering-mapping query, each wired to the deferred TLB ring and the mode's canonicality rule.
// CEP:WHY: design.md 4.2 requires the address-space object, page mapper, page unmapper, and permission manager; design.md 4.5 requires no invalid page-table entry, no unauthorized mapping, and no stale mapping after required invalidation, which this structure enforces by validating every argument (per-mode canonicality, alignment, flag set, pool exclusion) before allocation, refusing occupied slots, rolling back freshly allocated tables on every error, and enqueueing exactly one invalidation event before any mutation of an existing mapping; ticket CEP-99 makes the walk depth and canonicality width properties of the mode, so the mode is fixed at construction and every operation classifies addresses with the mode's rule.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: map_4k, unmap_4k, protect, and query return typed VmmErrors for every refused input (per-mode non-canonical, misaligned, unencodable, pool-aliased, occupied, overlapping, absent, exhausted, ring-full) and leave all reachable state unchanged on every error path; no allocation, no I/O, no panic on any input.
// CEP:ASSUMES: The mode is fixed for the space's lifetime and was built from the caller's CR4.LA57 detection (the register read is port scope); slot occupancy is a nonzero raw value, so transition entries reserve their slot exactly like present ones; the TLB event is enqueued before any mutation of an existing mapping, so a full ring aborts transactionally (the fail-closed choice documented in the crate root); the 2 MiB and 1 GiB operations live in large.rs and huge.rs over the same structure and the same walk engine.
// CEP:COST: map_4k and unmap_4k are O(index_count) walks with O(fresh tables) allocation and O(levels * 512) worst-case release scans; protect and query are O(index_count) walks; all operations allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/vmm_tests.rs (transactional suite MEM-c03), tests/vmm_mapping_tests.rs (arena and TLB matrices MEM-c04, MEM-c06), tests/vmm_levels_tests.rs (five-level walk matrix MEM-c14); Kani proofs proof_map_unmap_inverse, proof_double_map_is_transactional, proof_unmap_queues_exactly_one_invalidation.
// CEP:SECURITY: The structure is the mapping authority of the memory model (design.md 4.2, 4.5, 9.2; threat model TM-2): every va, pa, flag set, and table index is untrusted input validated before any mutation, and physical addresses inside the page-table pool are refused so control structures cannot be aliased as data pages.

//! The address space over the page-table arena.

use crate::addr::OFFSET_MASK;
use crate::arena::PageTableArena;
use crate::entry::{decode, encode, ADDRESS_MASK};
use crate::error::VmmError;
use crate::flags::MapFlags;
use crate::levels::PageLevels;
use crate::tlb::{TlbEvent, TlbEventKind, TlbRing};

/// One address space: the arena's root table walked as the mode's top
/// level, the paging mode, and the deferred TLB ring that carries its
/// invalidation obligations.
// CEP:WHAT: The address space structure.
// CEP:WHY: design.md 4.2 address-space object; owning the hierarchy root, the paging mode, and the invalidation queue makes the no-stale-mapping obligation a property of one structure rather than a caller convention, and makes the mode a fixed fact every walk consults (ticket CEP-99).
// CEP:STATUS: complete
// CEP:FAILURE: See the file header; typed errors with unchanged state on every path.
// CEP:ASSUMES: Single-owner discipline; the arena's table 0 is this space's root (PML4 in Four mode, PML5 in Five mode).
// CEP:COST: See the file header.
// CEP:EVIDENCE: cargo test -p civ-vmm (MEM-c03, MEM-c04, MEM-c05, MEM-c06, MEM-c14); Kani proofs over the map/unmap/double-map/TLB invariants.
// CEP:SECURITY: The single mapping authority over the arena (design.md 4.5).
#[derive(Debug)]
pub struct AddressSpace<'a> {
    /// The page-table arena backing this space.
    pub(crate) arena: PageTableArena<'a>,
    /// The pending invalidation events.
    pub(crate) tlb: TlbRing,
    /// The paging mode (CR4.LA57-derived; fixed at construction).
    pub(crate) levels: PageLevels,
}

impl<'a> AddressSpace<'a> {
    /// Adopts an arena as a 4-level (48-bit) address space: its table 0
    /// becomes this space's root PML4.
    // CEP:WHAT: Address-space constructor over a validated arena (4-level default).
    // CEP:WHY: The arena is the validated authority on the backing; adoption is then total, so construction cannot fail partially; the 4-level default preserves the crate's historical contract for callers that have not adopted LA57 (ticket CEP-99).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total (the arena has already validated the backing).
    // CEP:ASSUMES: The arena is not shared with another space (borrow-enforced).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests (MEM-c03).
    pub fn new(arena: PageTableArena<'a>) -> Self {
        Self {
            arena,
            tlb: TlbRing::new(),
            levels: PageLevels::Four,
        }
    }

    /// Adopts an arena as an address space of the given paging mode.
    ///
    /// In `Five` mode the arena's table 0 is walked as the PML5 and the
    /// space accepts the whole 57-bit canonical range; in `Four` mode it
    /// is walked as the PML4 and the space refuses the 48-bit-noncanonical
    /// class (which includes addresses canonical only under the 57-bit
    /// rule). The mode parameter stands in for the CR4.LA57 detection;
    /// the register read itself is port scope.
    // CEP:ID: MEM-a61
    // CEP:WHAT: Address-space constructor with the explicit paging-mode parameter (the CR4.LA57 stand-in).
    // CEP:WHY: ticket CEP-99 requires 5-level walks behind an explicit constructor-validated mode; fixing the mode at construction makes walk depth and canonicality width invariants of the space rather than per-operation arguments, so no operation can mix modes mid-hierarchy.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total (the arena has already validated the backing and the mode is a closed value type).
    // CEP:ASSUMES: The arena is not shared with another space (borrow-enforced); the mode was derived from the caller's CR4 read (port scope).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm five-level walk matrix (MEM-c14).
    // CEP:SECURITY: The mode decides which non-canonical class is refused with which typed error; both modes fail closed.
    pub fn new_with_levels(arena: PageTableArena<'a>, levels: PageLevels) -> Self {
        Self {
            arena,
            tlb: TlbRing::new(),
            levels,
        }
    }

    /// The paging mode this space walks (the CR4.LA57-derived parameter).
    // CEP:ID: MEM-a62
    // CEP:WHAT: Paging-mode accessor.
    // CEP:WHY: Callers, tests, and proofs need to observe which canonicality rule and walk depth apply; one read-only accessor keeps the mode observable without exposing any mutation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Fixed at construction.
    // CEP:COST: O(1) copy.
    // CEP:EVIDENCE: cargo test -p civ-vmm five-level walk matrix (MEM-c14).
    pub const fn levels(&self) -> PageLevels {
        self.levels
    }

    /// Read-only arena witness (accounting and backing inspection).
    // CEP:WHAT: Arena accessor.
    // CEP:WHY: Accounting invariants and transactionality byte-comparisons are observable through the read-only witness.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Read-only.
    // CEP:COST: O(1) slice reference.
    // CEP:EVIDENCE: cargo test -p civ-vmm arena matrix (MEM-c04).
    #[inline]
    pub fn arena(&self) -> &PageTableArena<'_> {
        &self.arena
    }

    /// Read-only TLB witness (pending count and generation).
    // CEP:WHAT: TLB accessor.
    // CEP:WHY: The exactly-one-event and generation invariants are observable through the read-only witness.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Read-only.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm TLB matrix (MEM-c06).
    #[inline]
    pub fn tlb(&self) -> &TlbRing {
        &self.tlb
    }

    /// Drains pending invalidation events in FIFO order.
    // CEP:WHAT: TLB drain forwarding.
    // CEP:WHY: The shootdown coordinator drains through the space that owns the ring, keeping the queue single-owner.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards TlbRing::drain_into's classification exactly (InvalidArgument when the buffer is smaller than the pending count, nothing drained).
    // CEP:ASSUMES: See TlbRing::drain_into.
    // CEP:COST: O(pending).
    // CEP:EVIDENCE: cargo test -p civ-vmm TLB matrix (MEM-c06).
    pub fn drain_tlb(&mut self, out: &mut [TlbEvent]) -> Result<usize, VmmError> {
        self.tlb.drain_into(out)
    }

    /// Maps one 4 KiB page.
    ///
    /// Requires a canonical (per this space's mode), 4 KiB-aligned virtual
    /// address, an encodable 4 KiB-aligned physical address outside the
    /// page-table pool, a flag set that passes validation with
    /// `large_page` clear, and an unoccupied leaf slot. Walks the mode's
    /// levels, allocating intermediates as needed; any failure (a 2 MiB or
    /// 1 GiB leaf in the way, an occupied leaf, arena exhaustion) rolls
    /// back every table this call allocated.
    // CEP:ID: MEM-a34
    // CEP:WHAT: Maps one 4 KiB page with full argument validation, an allocating mode-aware walk, double-map refusal, and rollback of every fresh table on error.
    // CEP:WHY: design.md 4.2 page mapper; the rollback discharges the no-partial-table obligation (design.md 4.5 no invalid page-table entry) so a failed map can never leave orphaned intermediates, and the double-map refusal keeps slot occupancy total (no unauthorized remap of a live page).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NonCanonical (Four) or NonCanonical57 (Five), Unaligned, InvalidFlags, InvalidAddress, or PaInPool for refused arguments; Overlap when a 2 MiB or 1 GiB leaf covers the page; DoubleMap when the leaf slot is occupied (nonzero, including transition entries); ArenaExhausted (with full rollback) when an intermediate cannot be allocated; state is unchanged on every error path.
    // CEP:ASSUMES: Slot occupancy is a nonzero raw value; fresh tables are empty by the arena's construction invariant, so rollback-by-release is exact.
    // CEP:COST: O(index_count) walk, O(1) leaf write, O(1) per fresh-table link; rollback O(fresh tables * 512).
    // CEP:EVIDENCE: cargo test -p civ-vmm mapping suite (MEM-c03, MEM-c04, MEM-c14); Kani proofs proof_map_unmap_inverse, proof_double_map_is_transactional.
    // CEP:SECURITY: Pool exclusion and double-map refusal are the unauthorized-mapping guards (design.md 4.5, threat model TM-2).
    pub fn map_4k(&mut self, va: u64, pa: u64, flags: MapFlags) -> Result<(), VmmError> {
        self.check_va_args(va, flags, OFFSET_MASK)?;
        self.check_pa_args(pa)?;
        let leaf = encode(pa, flags)?;
        let target_depth = self.levels.index_count() - 1;
        self.map_leaf_entry(va, leaf, target_depth)
    }

    /// Unmaps one 4 KiB page and returns its old physical address and flags.
    ///
    /// Requires a canonical (per this space's mode), 4 KiB-aligned address
    /// with a mapped 4 KiB leaf. Exactly one invalidation event
    /// (`Unmapped`) is queued before the entry is cleared; a full ring
    /// aborts with [`VmmError::TlbFull`] and mutates nothing. Newly empty
    /// intermediate tables are released upward along the walk chain (PT,
    /// then PD, then PDPT, then PML4 in 5-level mode; the root is never
    /// released), so the arena accounting returns to the pre-mapping
    /// baseline when the last page under a hierarchy branch goes away.
    // CEP:ID: MEM-a35
    // CEP:WHAT: Unmaps one 4 KiB page transactionally: queues exactly one invalidation before mutation, clears the leaf, and releases now-empty intermediates upward along the recorded chain.
    // CEP:WHY: design.md 4.2 page unmapper; design.md 4.5 no stale mapping after required invalidation (the pre-mutation enqueue) and no use-after-free of control structures (empty-intermediate release after the parent slot is cleared).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NonCanonical or NonCanonical57 for refused addresses; Unaligned for misalignment; NotMapped when any walk level or the leaf is absent; GranularityMismatch when a 2 MiB or 1 GiB leaf covers the address; InvalidEntry for structurally impossible entries; TlbFull aborts before any mutation; state is unchanged on every error path.
    // CEP:ASSUMES: Release decisions count nonzero slots, so transition entries keep their table alive.
    // CEP:COST: O(index_count) walk plus O(levels * 512) worst-case occupancy scans and scrubs; O(1) leaf clear.
    // CEP:EVIDENCE: cargo test -p civ-vmm unmapping suite (MEM-c03, MEM-c04, MEM-c14); Kani proofs proof_map_unmap_inverse, proof_unmap_queues_exactly_one_invalidation.
    // CEP:SECURITY: The pre-mutation enqueue is the fail-closed invalidation ordering; no unmap can complete without its queued event.
    pub fn unmap_4k(&mut self, va: u64) -> Result<(u64, MapFlags), VmmError> {
        if !self.levels.is_canonical(va) {
            return Err(self.levels.canonical_error());
        }
        if (va & OFFSET_MASK) != 0 {
            return Err(VmmError::Unaligned);
        }
        let target_depth = self.levels.index_count() - 1;
        self.unmap_leaf(va, target_depth, TlbEventKind::Unmapped)
    }

    /// Replaces the permissions of the covering leaf and returns the old flags.
    ///
    /// The virtual address must be 4 KiB-aligned and canonical for the
    /// mode; when the covering leaf is a 2 MiB page the address must
    /// additionally be 2 MiB-aligned, and when it is a 1 GiB page the
    /// address must be 1 GiB-aligned (protecting a large leaf names the
    /// whole leaf). Exactly one invalidation event (`Protect`) is queued
    /// before the entry is rewritten. The leaf's physical address and
    /// granularity are preserved; only the permission bits change. A
    /// not-present transition leaf of any granularity is protectable
    /// exactly like a present one: the replacement rewrites the dormant
    /// encoding's permission bits and unmap later returns them.
    // CEP:ID: MEM-a36
    // CEP:WHAT: Replaces the covering leaf's permission bits transactionally and returns the old flags, for 4 KiB, 2 MiB, and 1 GiB leaves.
    // CEP:WHY: design.md 4.2 permission manager; preserving the address and granularity while swapping only permissions keeps the operation exactly a permission change (design.md 4.5 permission correctness), and the pre-mutation enqueue keeps the change visible to the shootdown path; the alignment rule extends to the 1 GiB class (ticket CEP-102) so an interior page of any leaf is a classified refusal, never a silent partial protect.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the argument classifications of map_4k for refused inputs; NotMapped when no covering leaf exists; GranularityMismatch when the address names an interior page of a 2 MiB or 1 GiB leaf; InvalidEntry for structurally impossible entries (a PS bit at the page-table level); TlbFull aborts before any mutation; state is unchanged on every error path.
    // CEP:ASSUMES: The new flag set's large_page field must be clear (PS is structural and preserved from the old entry).
    // CEP:COST: O(index_count) walk plus O(1) entry rewrite.
    // CEP:EVIDENCE: cargo test -p civ-vmm protection suite (MEM-c03, MEM-c15); Kani proof proof_unmap_queues_exactly_one_invalidation.
    // CEP:SECURITY: Permission changes are the authority surface of a mapping; refusal paths never leave a half-updated entry.
    pub fn protect(&mut self, va: u64, new_flags: MapFlags) -> Result<MapFlags, VmmError> {
        self.check_va_args(va, new_flags, OFFSET_MASK)?;
        let (table, slot, leaf_shift) = match self.walk_covering(va)? {
            Some(leaf) => leaf,
            None => return Err(VmmError::NotMapped),
        };
        let raw = self.arena.entry(table, slot);
        let (pa, old_flags) = decode(raw)?;
        if leaf_shift == crate::addr::PT_SHIFT && old_flags.large_page {
            return Err(VmmError::InvalidEntry);
        }
        let alignment_mask = (1u64 << leaf_shift) - 1;
        if (va & alignment_mask) != 0 {
            return Err(VmmError::GranularityMismatch);
        }
        let mut replacement = new_flags;
        replacement.large_page = old_flags.large_page;
        let leaf_entry = encode(pa, replacement)?;
        self.tlb.enqueue(va, TlbEventKind::Protect)?;
        self.arena.set_entry(table, slot, leaf_entry);
        Ok(old_flags)
    }

    /// Reads the mapping covering a virtual address, if any.
    ///
    /// Total and read-only: a non-canonical address (for the mode) or any
    /// walk level absent answers `None`; a 2 MiB or 1 GiB leaf covering
    /// the address answers with its base physical address and flags
    /// (including the `large_page` marker). A not-present 4 KiB
    /// transition entry answers with its dormant mapping exactly like a
    /// not-present 2 MiB or 1 GiB leaf: the slot is occupied (a later map
    /// refuses it as a double map, unmap returns it), so the covering
    /// locator resolves it as the leaf. The returned physical address
    /// is the leaf's page base; callers add the page offset themselves.
    // CEP:ID: MEM-a37
    // CEP:WHAT: Reads the covering mapping (base physical address and flags) for any virtual address, read-only, at either paging mode.
    // CEP:WHY: design.md 4.2 mapping interfaces need a total probe that never mutates and never errors; the covering-leaf semantics make 4 KiB, 2 MiB, and 1 GiB mappings observable through one call with the large_page marker distinguishing them (tickets CEP-99, CEP-102).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every u64 (answers None for unmapped, non-canonical, or structurally anomalous addresses rather than erroring; the mutating operations classify anomalies with typed errors instead).
    // CEP:ASSUMES: The walk shares the mutating paths' validation, so a None answer means exactly "no covering mapping this model can name".
    // CEP:COST: O(index_count) walk, read-only.
    // CEP:EVIDENCE: cargo test -p civ-vmm query suite (MEM-c03, MEM-c05, MEM-c15); Kani proof proof_map_unmap_inverse.
    // CEP:SECURITY: Read-only; leaks only the mapping's base address and permission bits.
    pub fn query(&self, va: u64) -> Option<(u64, MapFlags)> {
        if !self.levels.is_canonical(va) {
            return None;
        }
        match self.walk_covering(va) {
            Ok(Some((table, slot, _shift))) => decode(self.arena.entry(table, slot)).ok(),
            _ => None,
        }
    }

    /// Validates a mapping's virtual address and flag arguments against
    /// this space's mode.
    // CEP:WHAT: Shared va/flags argument validation (mode-aware).
    // CEP:WHY: One gate for every mapping operation at every granularity keeps the refusal classifications identical across the mapping surface (standards 23.6.1 no duplicated checks) and makes the canonicality width a property of the space (ticket CEP-99).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidFlags for a large_page argument bit or a refused combination, NonCanonical (Four) or NonCanonical57 (Five) for a non-canonical address, Unaligned for an address outside the operation's alignment mask.
    // CEP:ASSUMES: The alignment mask names the operation's granularity.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm argument matrix (MEM-c02, MEM-c03, MEM-c13).
    pub(crate) fn check_va_args(
        &self,
        va: u64,
        flags: MapFlags,
        va_mask: u64,
    ) -> Result<(), VmmError> {
        if flags.large_page {
            return Err(VmmError::InvalidFlags);
        }
        flags.validate()?;
        if !self.levels.is_canonical(va) {
            return Err(self.levels.canonical_error());
        }
        if (va & va_mask) != 0 {
            return Err(VmmError::Unaligned);
        }
        Ok(())
    }

    /// Validates a mapping's physical address argument.
    // CEP:WHAT: Shared pa argument validation.
    // CEP:WHY: The encodable-window and pool-exclusion rules are one gate so no mapping path can skip them (design.md 4.5 no unauthorized mapping, no invalid cross-domain aliasing).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidAddress for an address with bits outside the encodable window (4 KiB misalignment included), PaInPool for an address inside the page-table pool.
    // CEP:ASSUMES: The granularity's extra alignment (2 MiB or 1 GiB) is checked by the large-page paths.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm argument matrix (MEM-c02, MEM-c03).
    pub(crate) fn check_pa_args(&self, pa: u64) -> Result<(), VmmError> {
        if (pa & !ADDRESS_MASK) != 0 {
            return Err(VmmError::InvalidAddress);
        }
        if pa < self.arena.pool_limit() {
            return Err(VmmError::PaInPool);
        }
        Ok(())
    }
}
