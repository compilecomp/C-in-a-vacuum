// CEP:FILE: source/kernel/civ-vmm/src/space.rs
// CEP:WHAT: The address space over the arena: the PML4-to-PT walk with on-demand intermediate allocation and rollback, 4 KiB mapping and unmapping with empty-intermediate release, permission replacement on the covering leaf, and the read-only covering-mapping query, each wired to the deferred TLB ring.
// CEP:WHY: design.md 4.2 requires the address-space object, page mapper, page unmapper, and permission manager; design.md 4.5 requires no invalid page-table entry, no unauthorized mapping, and no stale mapping after required invalidation, which this structure enforces by validating every argument before allocation, refusing occupied slots and pool addresses, rolling back freshly allocated tables on every error, and enqueueing exactly one invalidation event before any mutation of an existing mapping.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: map_4k, unmap_4k, protect, and query return typed VmmErrors for every refused input (non-canonical, misaligned, unencodable, pool-aliased, occupied, overlapping, absent, exhausted, ring-full) and leave all reachable state unchanged on every error path; no allocation, no I/O, no panic on any input.
// CEP:ASSUMES: The walk is at most four levels (PML4 is the reserved root, never allocated), so a 4 KiB map allocates at most three fresh tables and the fixed three-slot rollback record is sufficient by construction; slot occupancy is a nonzero raw value, so transition entries reserve their slot exactly like present ones; the TLB event is enqueued before any mutation of an existing mapping, so a full ring aborts transactionally (the fail-closed choice documented in the crate root); 2 MiB operations live in large.rs over the same structure.
// CEP:COST: map_4k is O(4) walks plus O(1) writes on the warm path; unmap_4k is O(4) walks plus O(3 * 512) worst-case occupancy scans and scrubs for empty-intermediate release; protect and query are O(4) walks; every error path with fresh tables performs rollback proportional to the tables allocated.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/vmm_tests.rs and tests/vmm_mapping_tests.rs (MEM-c03, MEM-c04); Kani proofs proof_map_unmap_inverse, proof_double_map_is_transactional, proof_unmap_queues_exactly_one_invalidation.
// CEP:SECURITY: The structure is the mapping boundary (design.md 4.2, 4.5, threat model TM-2): untrusted addresses, physical addresses, and flag sets are validated before any mutation, double maps and overlaps are refused before allocation, and pool addresses are refused so control structures cannot be aliased as data pages.

//! The address space over the page-table arena.

use crate::addr::{is_canonical, VaIndex, OFFSET_MASK};
use crate::arena::{PageTableArena, ROOT_TABLE_INDEX};
use crate::entry::{decode, encode, ADDRESS_MASK, EMPTY_ENTRY};
use crate::error::VmmError;
use crate::flags::{MapFlags, INTERMEDIATE_TABLE_FLAGS};
use crate::tlb::{TlbEvent, TlbEventKind, TlbRing};

/// Rollback record capacity: a 4 KiB walk allocates at most PDPT, PD, PT.
// CEP:WHAT: Fresh-table record capacity constant.
// CEP:WHY: The root is never allocated, so three slots cover the deepest walk; the bound is structural, not tunable.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Four-level paging with a reserved root.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm walk tests (MEM-c03, MEM-c04).
const FRESH_LINK_CAPACITY: usize = 3;

/// One recorded allocation of the current walk: the fresh table and the
/// parent slot linking it, for rollback.
// CEP:WHAT: The fresh-table link record.
// CEP:WHY: Rollback must clear the parent slot and release the table it linked; recording both makes the rollback walk exact.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain value type.
// CEP:ASSUMES: The parent is the table the walk linked into.
// CEP:COST: O(1) copy.
// CEP:EVIDENCE: cargo test -p civ-vmm rollback tests (MEM-c04).
#[derive(Copy, Clone)]
pub(crate) struct FreshLink {
    table: u32,
    parent: u32,
    slot: u16,
}

/// The rollback record of the current walk.
// CEP:WHAT: The fixed-capacity fresh-table stack.
// CEP:WHY: A bounded record keeps rollback allocation-free; the capacity is the structural walk depth.
// CEP:STATUS: complete
// CEP:FAILURE: push returns VmmError::InvalidArgument when the record is full, an unreachable defensive arm (the walk cannot allocate more than the capacity).
// CEP:ASSUMES: Capacity matches the walk depth bound.
// CEP:COST: O(1) push.
// CEP:EVIDENCE: cargo test -p civ-vmm rollback tests (MEM-c04).
pub(crate) struct FreshLinks {
    links: [FreshLink; FRESH_LINK_CAPACITY],
    count: usize,
}

impl FreshLink {
    // CEP:WHAT: The empty link record.
    // CEP:WHY: Array initialization needs a named empty value.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: never read when count excludes it.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm rollback tests.
    const fn empty() -> Self {
        Self {
            table: ROOT_TABLE_INDEX,
            parent: ROOT_TABLE_INDEX,
            slot: 0,
        }
    }
}

impl FreshLinks {
    // CEP:WHAT: The empty rollback record.
    // CEP:WHY: Walks start with no fresh tables.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests.
    pub(crate) const fn empty() -> Self {
        Self {
            links: [FreshLink::empty(); FRESH_LINK_CAPACITY],
            count: 0,
        }
    }

    // CEP:WHAT: Records one fresh-table link.
    // CEP:WHY: Rollback needs every allocation of the current walk in order.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::InvalidArgument if the record is full (defensive; unreachable within the walk-depth bound).
    // CEP:ASSUMES: count <= capacity at all times.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests.
    pub(crate) fn push(&mut self, link: FreshLink) -> Result<(), VmmError> {
        if self.count == FRESH_LINK_CAPACITY {
            return Err(VmmError::InvalidArgument);
        }
        self.links[self.count] = link;
        self.count += 1;
        Ok(())
    }
}

/// One address space: the arena's root table walked as a PML4, plus the
/// deferred TLB ring that carries its invalidation obligations.
// CEP:WHAT: The address space structure.
// CEP:WHY: design.md 4.2 address-space object; owning both the hierarchy root and the invalidation queue makes the no-stale-mapping obligation a property of one structure rather than a caller convention.
// CEP:STATUS: complete
// CEP:FAILURE: See the file header; typed errors with unchanged state on every path.
// CEP:ASSUMES: Single-owner discipline; the arena's table 0 is this space's root.
// CEP:COST: See the file header.
// CEP:EVIDENCE: cargo test -p civ-vmm (MEM-c03, MEM-c04, MEM-c05, MEM-c06); Kani proofs over the map/unmap/double-map/TLB invariants.
// CEP:SECURITY: The single mapping authority over the arena (design.md 4.5).
#[derive(Debug)]
pub struct AddressSpace<'a> {
    /// The page-table arena backing this space.
    pub(crate) arena: PageTableArena<'a>,
    /// The pending invalidation events.
    pub(crate) tlb: TlbRing,
}

impl<'a> AddressSpace<'a> {
    /// Adopts an arena: its table 0 becomes this space's root PML4.
    // CEP:WHAT: Address-space constructor over a validated arena.
    // CEP:WHY: The arena is the validated authority on the backing; adoption is then total, so construction cannot fail partially.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total (the arena has already validated the backing).
    // CEP:ASSUMES: The arena is not shared with another space (borrow-enforced).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests (MEM-c03).
    pub fn new(arena: PageTableArena<'a>) -> Self {
        Self {
            arena,
            tlb: TlbRing::new(),
        }
    }

    /// Read-only arena witness (accounting and backing inspection).
    // CEP:WHAT: Arena accessor.
    // CEP:WHY: Accounting invariants and transactionality byte-comparisons are observable through the read-only witness.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Read-only.
    // CEP:COST: O(1).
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
    /// Requires a canonical, 4 KiB-aligned virtual address, an encodable
    /// 4 KiB-aligned physical address outside the page-table pool, a flag
    /// set that passes validation with `large_page` clear, and an
    /// unoccupied leaf slot. Walks PML4 to PT, allocating intermediates as
    /// needed; any failure (a 2 MiB leaf in the way, an occupied leaf,
    /// arena exhaustion) rolls back every table this call allocated.
    // CEP:ID: MEM-a34
    // CEP:WHAT: Maps one 4 KiB page with full argument validation, an allocating four-level walk, double-map refusal, and rollback of every fresh table on error.
    // CEP:WHY: design.md 4.2 page mapper; the rollback discharges the no-partial-table obligation (design.md 4.5 no invalid page-table entry) so a failed map can never leave orphaned intermediates, and the double-map refusal keeps slot occupancy total (no unauthorized remap of a live page).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NonCanonical, Unaligned, InvalidFlags, InvalidAddress, or PaInPool for refused arguments; Overlap when a 2 MiB leaf covers the page; DoubleMap when the leaf slot is occupied (nonzero, including transition entries); ArenaExhausted (with full rollback) when an intermediate cannot be allocated; state is unchanged on every error path.
    // CEP:ASSUMES: Slot occupancy is a nonzero raw value; fresh tables are empty by the arena's construction invariant, so rollback-by-release is exact.
    // CEP:COST: O(4) walk, O(1) leaf write, O(1) per fresh-table link; rollback O(fresh tables * 512).
    // CEP:EVIDENCE: cargo test -p civ-vmm mapping suite (MEM-c03, MEM-c04); Kani proofs proof_map_unmap_inverse, proof_double_map_is_transactional.
    // CEP:SECURITY: Pool exclusion and double-map refusal are the unauthorized-mapping guards (design.md 4.5, threat model TM-2).
    pub fn map_4k(&mut self, va: u64, pa: u64, flags: MapFlags) -> Result<(), VmmError> {
        Self::check_va_args(va, flags, OFFSET_MASK)?;
        self.check_pa_args(pa)?;
        let leaf = encode(pa, flags)?;
        let index = VaIndex::from_va(va);
        let mut fresh = FreshLinks::empty();
        let pdpt = match self.descend_or_alloc(
            ROOT_TABLE_INDEX,
            index.pml4,
            &mut fresh,
            VmmError::InvalidEntry,
        ) {
            Ok(child) => child,
            Err(err) => return Err(self.abort_mapping(&mut fresh, err)),
        };
        let pd = match self.descend_or_alloc(pdpt, index.pdpt, &mut fresh, VmmError::InvalidEntry) {
            Ok(child) => child,
            Err(err) => return Err(self.abort_mapping(&mut fresh, err)),
        };
        let pt = match self.descend_or_alloc(pd, index.pd, &mut fresh, VmmError::Overlap) {
            Ok(child) => child,
            Err(err) => return Err(self.abort_mapping(&mut fresh, err)),
        };
        let slot_raw = self.arena.entry(pt, index.pt);
        if slot_raw != EMPTY_ENTRY {
            return Err(self.abort_mapping(&mut fresh, VmmError::DoubleMap));
        }
        self.arena.set_entry(pt, index.pt, leaf);
        Ok(())
    }

    /// Unmaps one 4 KiB page and returns its old physical address and flags.
    ///
    /// Requires a canonical, 4 KiB-aligned address with a mapped 4 KiB
    /// leaf. Exactly one invalidation event (`Unmapped`) is queued before
    /// the entry is cleared; a full ring aborts with [`VmmError::TlbFull`]
    /// and mutates nothing. Newly empty intermediate tables are released
    /// upward (PT, then PD, then PDPT; the root is never released), so the
    /// arena accounting returns to the pre-mapping baseline when the last
    /// page under a hierarchy branch goes away.
    // CEP:ID: MEM-a35
    // CEP:WHAT: Unmaps one 4 KiB page transactionally: queues exactly one invalidation before mutation, clears the leaf, and releases now-empty intermediates upward.
    // CEP:WHY: design.md 4.2 page unmapper; design.md 4.5 no stale mapping after required invalidation (the pre-mutation enqueue) and no use-after-free of control structures (empty-intermediate release after the parent slot is cleared).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NonCanonical or Unaligned for refused addresses; NotMapped when any walk level or the leaf is absent; GranularityMismatch when a 2 MiB leaf covers the address (use unmap_2m); InvalidEntry for structurally impossible entries; TlbFull aborts before any mutation; state is unchanged on every error path.
    // CEP:ASSUMES: Release decisions count nonzero slots, so transition entries keep their table alive.
    // CEP:COST: O(4) walk plus O(3 * 512) worst-case occupancy scans and scrubs; O(1) leaf clear.
    // CEP:EVIDENCE: cargo test -p civ-vmm unmapping suite (MEM-c03, MEM-c04); Kani proofs proof_map_unmap_inverse, proof_unmap_queues_exactly_one_invalidation.
    // CEP:SECURITY: The pre-mutation enqueue is the fail-closed invalidation ordering; no unmap can complete without its queued event.
    pub fn unmap_4k(&mut self, va: u64) -> Result<(u64, MapFlags), VmmError> {
        if !is_canonical(va) {
            return Err(VmmError::NonCanonical);
        }
        if (va & OFFSET_MASK) != 0 {
            return Err(VmmError::Unaligned);
        }
        let index = VaIndex::from_va(va);
        let pdpt = match self.child_at(ROOT_TABLE_INDEX, index.pml4, VmmError::InvalidEntry) {
            Ok(Some(child)) => child,
            Ok(None) => return Err(VmmError::NotMapped),
            Err(err) => return Err(err),
        };
        let pd = match self.child_at(pdpt, index.pdpt, VmmError::InvalidEntry) {
            Ok(Some(child)) => child,
            Ok(None) => return Err(VmmError::NotMapped),
            Err(err) => return Err(err),
        };
        let pt = match self.child_at(pd, index.pd, VmmError::GranularityMismatch) {
            Ok(Some(child)) => child,
            Ok(None) => return Err(VmmError::NotMapped),
            Err(err) => return Err(err),
        };
        let raw = self.arena.entry(pt, index.pt);
        if raw == EMPTY_ENTRY {
            return Err(VmmError::NotMapped);
        }
        let (pa, flags) = decode(raw)?;
        if flags.large_page {
            return Err(VmmError::InvalidEntry);
        }
        self.tlb.enqueue(va, TlbEventKind::Unmapped)?;
        self.arena.set_entry(pt, index.pt, EMPTY_ENTRY);
        if self.release_if_empty(pt, pd, index.pd) && self.release_if_empty(pd, pdpt, index.pdpt) {
            self.release_if_empty(pdpt, ROOT_TABLE_INDEX, index.pml4);
        }
        Ok((pa, flags))
    }

    /// Replaces the permissions of the covering leaf and returns the old flags.
    ///
    /// The virtual address must be 4 KiB-aligned; when the covering leaf
    /// is a 2 MiB page, the address must additionally be 2 MiB-aligned
    /// (protecting a large page names the whole 2 MiB). Exactly one
    /// invalidation event (`Protect`) is queued before the entry is
    /// rewritten. The leaf's physical address and granularity are
    /// preserved; only the permission bits change.
    // CEP:ID: MEM-a36
    // CEP:WHAT: Replaces the covering leaf's permission bits transactionally and returns the old flags.
    // CEP:WHY: design.md 4.2 permission manager; preserving the address and granularity while swapping only permissions keeps the operation exactly a permission change (design.md 4.5 permission correctness), and the pre-mutation enqueue keeps the change visible to the shootdown path.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the argument classifications of map_4k for refused inputs; NotMapped when no covering leaf exists; GranularityMismatch when the address names an interior 4 KiB page of a 2 MiB leaf; InvalidEntry for structurally impossible entries; TlbFull aborts before any mutation; state is unchanged on every error path.
    // CEP:ASSUMES: The new flag set's large_page field must be clear (PS is structural and preserved from the old entry).
    // CEP:COST: O(4) walk plus O(1) entry rewrite.
    // CEP:EVIDENCE: cargo test -p civ-vmm protection suite (MEM-c03); Kani proof proof_unmap_queues_exactly_one_invalidation.
    // CEP:SECURITY: Permission changes are the authority surface of a mapping; refusal paths never leave a half-updated entry.
    pub fn protect(&mut self, va: u64, new_flags: MapFlags) -> Result<MapFlags, VmmError> {
        Self::check_va_args(va, new_flags, OFFSET_MASK)?;
        let index = VaIndex::from_va(va);
        let pdpt = match self.child_at(ROOT_TABLE_INDEX, index.pml4, VmmError::InvalidEntry) {
            Ok(Some(child)) => child,
            Ok(None) => return Err(VmmError::NotMapped),
            Err(err) => return Err(err),
        };
        let pd = match self.child_at(pdpt, index.pdpt, VmmError::InvalidEntry) {
            Ok(Some(child)) => child,
            Ok(None) => return Err(VmmError::NotMapped),
            Err(err) => return Err(err),
        };
        let (leaf_table, leaf_slot) = match self.leaf_slot_at(pd, &index) {
            Ok(Some(leaf)) => leaf,
            Ok(None) => return Err(VmmError::NotMapped),
            Err(err) => return Err(err),
        };
        let raw = self.arena.entry(leaf_table, leaf_slot);
        let (pa, old_flags) = decode(raw)?;
        if leaf_table != pd && old_flags.large_page {
            return Err(VmmError::InvalidEntry);
        }
        if leaf_table == pd && (va & crate::addr::LARGE_PAGE_OFFSET_MASK) != 0 {
            return Err(VmmError::GranularityMismatch);
        }
        let mut replacement = new_flags;
        replacement.large_page = old_flags.large_page;
        let leaf_entry = encode(pa, replacement)?;
        self.tlb.enqueue(va, TlbEventKind::Protect)?;
        self.arena.set_entry(leaf_table, leaf_slot, leaf_entry);
        Ok(old_flags)
    }

    /// Reads the mapping covering a virtual address, if any.
    ///
    /// Total and read-only: a non-canonical address or any walk level
    /// absent answers `None`; a 2 MiB leaf covering the address answers
    /// with its base physical address and flags (including the
    /// `large_page` marker). The returned physical address is the leaf's
    /// page base; callers add the page offset themselves.
    // CEP:ID: MEM-a37
    // CEP:WHAT: Reads the covering mapping (base physical address and flags) for any virtual address, read-only.
    // CEP:WHY: design.md 4.2 mapping interfaces need a total probe that never mutates and never errors; the covering-leaf semantics make 4 KiB and 2 MiB mappings observable through one call with the large_page marker distinguishing them.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every u64 (answers None for unmapped, non-canonical, or structurally anomalous addresses rather than erroring; the mutating operations classify anomalies with typed errors instead).
    // CEP:ASSUMES: The walk shares the mutating paths' validation, so a None answer means exactly "no covering mapping this model can name".
    // CEP:COST: O(4) walk, read-only.
    // CEP:EVIDENCE: cargo test -p civ-vmm query suite (MEM-c03, MEM-c05); Kani proof proof_map_unmap_inverse.
    // CEP:SECURITY: Read-only; leaks only the mapping's base address and permission bits.
    pub fn query(&self, va: u64) -> Option<(u64, MapFlags)> {
        if !is_canonical(va) {
            return None;
        }
        let index = VaIndex::from_va(va);
        let pdpt = match self.child_at(ROOT_TABLE_INDEX, index.pml4, VmmError::InvalidEntry) {
            Ok(Some(child)) => child,
            _ => return None,
        };
        let pd = match self.child_at(pdpt, index.pdpt, VmmError::InvalidEntry) {
            Ok(Some(child)) => child,
            _ => return None,
        };
        match self.leaf_slot_at(pd, &index) {
            Ok(Some((table, slot))) => decode(self.arena.entry(table, slot)).ok(),
            _ => None,
        }
    }

    /// Validates a mapping's virtual address and flag arguments.
    // CEP:WHAT: Shared va/flags argument validation.
    // CEP:WHY: One gate for map_4k, map_2m, and protect keeps the refusal classifications identical across the mapping surface (standards 23.6.1 no duplicated checks).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidFlags for a large_page argument bit or a refused combination, NonCanonical for a non-canonical address, Unaligned for an address outside the operation's alignment mask.
    // CEP:ASSUMES: The alignment mask names the operation's granularity.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm argument matrix (MEM-c02, MEM-c03).
    pub(crate) fn check_va_args(va: u64, flags: MapFlags, va_mask: u64) -> Result<(), VmmError> {
        if flags.large_page {
            return Err(VmmError::InvalidFlags);
        }
        flags.validate()?;
        if !is_canonical(va) {
            return Err(VmmError::NonCanonical);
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
    // CEP:ASSUMES: The granularity's extra alignment (2 MiB) is checked by the large-page path.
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

    /// Descends one level, allocating and recording a fresh table when the
    /// parent slot is empty; `blocked` names the classification for a
    /// large-page entry at this level.
    // CEP:WHAT: The allocating descend step with rollback recording.
    // CEP:WHY: The map paths share one descend-and-allocate step so fresh-table recording and the blocked-entry classification cannot diverge between levels; an allocation that cannot be linked is released before the error propagates, so the caller's rollback record stays exact.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards alloc_table's ArenaExhausted and InvalidEntry with nothing allocated in this step; releases the bare child and forwards the error when linking fails, so every error path leaves the arena exactly as it was.
    // CEP:ASSUMES: The blocked error names the semantic of a large entry at this level (InvalidEntry at PML4/PDPT, Overlap at PD).
    // CEP:COST: O(1) plus the allocation.
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests (MEM-c03, MEM-c04, MEM-c05).
    pub(crate) fn descend_or_alloc(
        &mut self,
        parent: u32,
        slot: u16,
        fresh: &mut FreshLinks,
        blocked: VmmError,
    ) -> Result<u32, VmmError> {
        let raw = self.arena.entry(parent, slot);
        if raw != EMPTY_ENTRY {
            return self.descend_present(raw, blocked);
        }
        let child = self.arena.alloc_table()?;
        if let Err(err) = self.link_fresh(parent, slot, child, fresh) {
            self.arena.release_table(child);
            return Err(err);
        }
        Ok(child)
    }

    /// Resolves a present, non-large entry into its child table index.
    // CEP:WHAT: Present-entry descend resolution.
    // CEP:WHY: Every walk level decodes intermediates through one resolution so non-present or large placements classify identically everywhere.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards decode's ReservedFlags; returns InvalidEntry for a non-present intermediate (the model never mints one); returns the caller's blocked error for a large entry.
    // CEP:ASSUMES: Intermediates are always present in minted state.
    // CEP:COST: O(1) decode and bounds check.
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests.
    pub(crate) fn descend_present(&self, raw: u64, blocked: VmmError) -> Result<u32, VmmError> {
        let (addr, flags) = decode(raw)?;
        if !flags.present {
            return Err(VmmError::InvalidEntry);
        }
        if flags.large_page {
            return Err(blocked);
        }
        self.arena.table_index_of(addr)
    }

    /// Reads the child table index at one slot, `None` when the slot is empty.
    // CEP:WHAT: Read-only descend step for the unmapping and protection walks.
    // CEP:WHY: The non-allocating walks share one step so absence and blocked-entry classifications stay identical.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards descend_present's classifications; Ok(None) for an empty slot.
    // CEP:ASSUMES: The blocked error names the large-entry semantics of the level.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests (MEM-c03, MEM-c05).
    pub(crate) fn child_at(
        &self,
        parent: u32,
        slot: u16,
        blocked: VmmError,
    ) -> Result<Option<u32>, VmmError> {
        let raw = self.arena.entry(parent, slot);
        if raw == EMPTY_ENTRY {
            return Ok(None);
        }
        let child = self.descend_present(raw, blocked)?;
        Ok(Some(child))
    }

    /// Locates the covering leaf under one page directory: the PD slot
    /// itself when it is a 2 MiB leaf, otherwise the PT slot it names.
    // CEP:WHAT: Covering-leaf locator.
    // CEP:WHY: protect and query must see 4 KiB and 2 MiB leaves through one locator so the two granularities cannot diverge between operations.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards decode's and child_at's classifications; Ok(None) when the PD slot or the PT slot is empty.
    // CEP:ASSUMES: The PD table index is valid (validated by the caller's walk).
    // CEP:COST: O(1) plus one child_at.
    // CEP:EVIDENCE: cargo test -p civ-vmm protection and query suites (MEM-c03, MEM-c05).
    pub(crate) fn leaf_slot_at(
        &self,
        pd: u32,
        index: &VaIndex,
    ) -> Result<Option<(u32, u16)>, VmmError> {
        let pd_raw = self.arena.entry(pd, index.pd);
        if pd_raw == EMPTY_ENTRY {
            return Ok(None);
        }
        if Self::entry_is_large(pd_raw)? {
            return Ok(Some((pd, index.pd)));
        }
        let pt = match self.child_at(pd, index.pd, VmmError::InvalidEntry)? {
            Some(child) => child,
            None => return Ok(None),
        };
        let pt_raw = self.arena.entry(pt, index.pt);
        if pt_raw == EMPTY_ENTRY {
            return Ok(None);
        }
        Ok(Some((pt, index.pt)))
    }

    /// Reports whether one entry carries the PS bit.
    // CEP:WHAT: Large-entry predicate.
    // CEP:WHY: The covering-leaf locator and the walk share one decode-based test.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards decode's ReservedFlags.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1) decode.
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests.
    pub(crate) fn entry_is_large(raw: u64) -> Result<bool, VmmError> {
        let (_addr, flags) = decode(raw)?;
        Ok(flags.large_page)
    }

    /// Links one fresh child into its parent slot and records it for rollback.
    // CEP:WHAT: Fresh-table linking step.
    // CEP:WHY: Rollback needs the link recorded before it is written, so a failure between allocation and linkage leaves only a bare child the caller releases; the record and the hierarchy cannot drift apart because the write happens only after the record exists.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards frame_address's, encode's, and push's defensive errors before any write; on failure nothing has been written and the caller must release the bare child (unreachable within the walk bounds: the frame multiply cannot overflow for u32 indices and INTERMEDIATE_TABLE_FLAGS validates).
    // CEP:ASSUMES: The parent slot was empty; the child is a fresh, empty table.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests (MEM-c03); exhaustion rollback (MEM-c04).
    pub(crate) fn link_fresh(
        &mut self,
        parent: u32,
        slot: u16,
        child: u32,
        fresh: &mut FreshLinks,
    ) -> Result<(), VmmError> {
        let frame = self.arena.frame_address(child)?;
        let entry = encode(frame, INTERMEDIATE_TABLE_FLAGS)?;
        fresh.push(FreshLink {
            table: child,
            parent,
            slot,
        })?;
        self.arena.set_entry(parent, slot, entry);
        Ok(())
    }

    /// Rolls back every fresh table of the aborted walk, deepest first.
    // CEP:WHAT: Rollback walk over the fresh record.
    // CEP:WHY: Clearing each parent link before releasing the table it points to restores the exact pre-walk hierarchy and accounting (design.md 4.5 no partial tables after a failed map).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the record is bounded and the operations are infallible for recorded links.
    // CEP:ASSUMES: The record holds exactly this walk's allocations.
    // CEP:COST: O(fresh tables * 512) for the release scrubs.
    // CEP:EVIDENCE: cargo test -p civ-vmm exhaustion rollback (MEM-c04).
    pub(crate) fn rollback_fresh(&mut self, fresh: &mut FreshLinks) {
        while fresh.count > 0 {
            fresh.count -= 1;
            let link = fresh.links[fresh.count];
            self.arena.set_entry(link.parent, link.slot, EMPTY_ENTRY);
            self.arena.release_table(link.table);
        }
    }

    /// Rolls back and forwards the aborting error.
    // CEP:WHAT: Abort-with-rollback helper.
    // CEP:WHY: One expression keeps every error path of the allocating walks transactional by construction.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns the error it was given after restoring state.
    // CEP:ASSUMES: The fresh record belongs to the aborted walk.
    // CEP:COST: rollback_fresh's cost.
    // CEP:EVIDENCE: cargo test -p civ-vmm exhaustion rollback (MEM-c04).
    pub(crate) fn abort_mapping(&mut self, fresh: &mut FreshLinks, err: VmmError) -> VmmError {
        self.rollback_fresh(fresh);
        err
    }

    /// Releases one table when it has become empty, clearing the parent
    /// slot that linked it; reports whether the release happened.
    // CEP:WHAT: Empty-intermediate release step.
    // CEP:WHY: Unmap must return empty intermediates to the arena after clearing the parent link, so the hierarchy never retains or frees a table it still references (design.md 4.5 no use-after-free).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; infallible for validated indices (the release primitive documents the precondition).
    // CEP:ASSUMES: The parent slot links the table; occupancy counts nonzero slots.
    // CEP:COST: O(512) occupancy scan plus O(512) scrub on release.
    // CEP:EVIDENCE: cargo test -p civ-vmm unmap frees intermediates (MEM-c04).
    pub(crate) fn release_if_empty(&mut self, table: u32, parent: u32, slot: u16) -> bool {
        if self.arena.occupied_count(table) != 0 {
            return false;
        }
        self.arena.set_entry(parent, slot, EMPTY_ENTRY);
        self.arena.release_table(table);
        true
    }
}
