// CEP:FILE: source/kernel/civ-vmm/src/large.rs
// CEP:WHAT: The 2 MiB large-page operations over the address space: mapping a PS-bit leaf at the page-directory level with cross-granularity overlap refusal (both directions), releasing the orphaned empty page table when a leaf replaces its pointer, and unmapping a large page with empty-intermediate release upward.
// CEP:WHY: design.md 4.2 huge-page management; design.md 4.5 no invalid page-table entry and no unauthorized mapping require the overlap detection to be exact: a 4 KiB map under a 2 MiB leaf is refused (a hardware walker would never reach the PT), a 2 MiB map over any occupied 4 KiB slot in the range is refused (the leaf would silently drop those mappings), and a 2 MiB map over an existing 2 MiB leaf is a same-granularity double map.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: map_2m and unmap_2m return typed VmmErrors for every refused input (non-canonical, misaligned, unencodable, pool-aliased, occupied, overlapping, absent, granularity-mismatched, ring-full) and leave all reachable state unchanged on every error path; no allocation, no I/O, no panic on any input.
// CEP:ASSUMES: A 2 MiB leaf replaces an empty page-table pointer atomically: the empty table is released and the leaf written in one operation with no observable intermediate state (single-owner discipline); huge-page demotion (splitting a 2 MiB leaf into 4 KiB mappings) and promotion (building a 2 MiB leaf over existing 4 KiB mappings by coalescing) are out of scope and recorded as ticket CEP-100, so the overlap refusals here are the conservative boundary.
// CEP:COST: map_2m is O(2) walk levels plus O(512) occupancy scan when a page table occupies the range, plus O(512) scrub when the empty table is released; unmap_2m is O(2) walk levels plus O(2 * 512) worst-case release scans and scrubs.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/vmm_mapping_tests.rs (large-page matrix MEM-c05); Kani proof proof_map_unmap_inverse covers the shared walk machinery.
// CEP:SECURITY: Cross-granularity refusals prevent both privilege-granting splits (a 2 MiB leaf covering pages whose 4 KiB permissions differed) and mapping loss (a 4 KiB map hidden under a 2 MiB leaf); the pool-exclusion and double-map rules of the shared paths apply unchanged.

//! 2 MiB large-page operations.

use crate::addr::{is_canonical, VaIndex, LARGE_PAGE_OFFSET_MASK};
use crate::arena::ROOT_TABLE_INDEX;
use crate::entry::{decode, encode, EMPTY_ENTRY};
use crate::error::VmmError;
use crate::flags::MapFlags;
use crate::space::{AddressSpace, FreshLinks};
use crate::tlb::TlbEventKind;

impl<'a> AddressSpace<'a> {
    /// Maps one 2 MiB large page at the page-directory level.
    ///
    /// Requires a canonical, 2 MiB-aligned virtual address, an encodable
    /// 2 MiB-aligned physical address outside the page-table pool, and a
    /// flag set that passes validation with `large_page` clear (the
    /// operation sets the PS bit itself; at the PT level bit 7 is PAT, so
    /// a caller-supplied large-page flag would encode a different mapping
    /// than intended). Overlap is refused in both directions: an existing
    /// 2 MiB leaf at the slot is a [`VmmError::DoubleMap`], and any
    /// occupied 4 KiB slot under the range is an [`VmmError::Overlap`].
    /// An empty target slot of an existing page directory takes the leaf
    /// directly with no allocation, exactly as the freshly allocated
    /// branch does. When the slot already links an empty page table, that
    /// table is released (the leaf replaces the pointer), so no orphaned
    /// table remains. Any failure rolls back every table this call
    /// allocated.
    // CEP:ID: MEM-a38
    // CEP:WHAT: Maps one 2 MiB large page with 2 MiB alignment checks, cross-granularity overlap refusals, empty-slot leaf placement in an existing page directory, empty-table release, and rollback.
    // CEP:WHY: design.md 4.2 huge-page management; the exact overlap rules keep the mapping set unambiguous at both granularities (design.md 4.5 no unauthorized mapping), and the empty-table release keeps the accounting invariant (no allocated-but-unreachable table) after a leaf replaces a pointer.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the shared argument classifications (InvalidFlags for a large_page argument, NonCanonical, Unaligned at 2 MiB, InvalidAddress for a misaligned or unencodable pa, PaInPool); InvalidEntry for structurally impossible intermediates; DoubleMap over an existing 2 MiB leaf; Overlap when 4 KiB mappings occupy the range; ArenaExhausted with full rollback; state is unchanged on every error path.
    // CEP:ASSUMES: Demotion and promotion are out of scope (ticket CEP-100); the walk shares the space's validation machinery.
    // CEP:COST: O(2) levels plus O(512) occupancy scan and O(512) scrub on the empty-table release path.
    // CEP:EVIDENCE: cargo test -p civ-vmm large-page matrix (MEM-c05).
    // CEP:SECURITY: The both-direction overlap refusal is the aliasing guard between granularities; pool exclusion and double-map refusal are inherited.
    pub fn map_2m(&mut self, va: u64, pa: u64, flags: MapFlags) -> Result<(), VmmError> {
        Self::check_va_args(va, flags, LARGE_PAGE_OFFSET_MASK)?;
        if (pa & LARGE_PAGE_OFFSET_MASK) != 0 {
            return Err(VmmError::InvalidAddress);
        }
        self.check_pa_args(pa)?;
        let mut leaf_flags = flags;
        leaf_flags.large_page = true;
        let leaf = encode(pa, leaf_flags)?;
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
        let pd_entry = self.arena.entry(pdpt, index.pdpt);
        if pd_entry == EMPTY_ENTRY {
            let pd = match self.arena.alloc_table() {
                Ok(table) => table,
                Err(err) => return Err(self.abort_mapping(&mut fresh, err)),
            };
            if let Err(err) = self.link_fresh(pdpt, index.pdpt, pd, &mut fresh) {
                self.arena.release_table(pd);
                return Err(self.abort_mapping(&mut fresh, err));
            }
            self.arena.set_entry(pd, index.pd, leaf);
            return Ok(());
        }
        let pd = match self.descend_present(pd_entry, VmmError::InvalidEntry) {
            Ok(child) => child,
            Err(err) => return Err(self.abort_mapping(&mut fresh, err)),
        };
        let slot_raw = self.arena.entry(pd, index.pd);
        if slot_raw == EMPTY_ENTRY {
            // The page directory exists and the target slot is free: the
            // leaf takes the slot directly (no allocation, no replacement),
            // exactly as the freshly allocated branch above does.
            self.arena.set_entry(pd, index.pd, leaf);
            return Ok(());
        }
        let (_pa, slot_flags) = match decode(slot_raw) {
            Ok(decoded) => decoded,
            Err(err) => return Err(self.abort_mapping(&mut fresh, err)),
        };
        if slot_flags.large_page {
            return Err(self.abort_mapping(&mut fresh, VmmError::DoubleMap));
        }
        match self.empty_child_pt(pd, index.pd) {
            Ok(Some(empty_pt)) => self.arena.release_table(empty_pt),
            Ok(None) => return Err(self.abort_mapping(&mut fresh, VmmError::Overlap)),
            Err(err) => return Err(self.abort_mapping(&mut fresh, err)),
        }
        self.arena.set_entry(pd, index.pd, leaf);
        Ok(())
    }

    /// Unmaps one 2 MiB large page and returns its old physical address
    /// and flags.
    ///
    /// Requires a canonical, 2 MiB-aligned address whose covering leaf is
    /// a 2 MiB page. Exactly one invalidation event (`LargePage`) is
    /// queued before the entry is cleared; a full ring aborts with
    /// [`VmmError::TlbFull`] and mutates nothing. Newly empty intermediates
    /// are released upward (PD, then PDPT).
    // CEP:ID: MEM-a39
    // CEP:WHAT: Unmaps one 2 MiB large page transactionally: queues exactly one LargePage invalidation before mutation, clears the leaf, and releases now-empty intermediates upward.
    // CEP:WHY: design.md 4.2 page unmapper at huge-page granularity; design.md 4.5 no stale mapping after required invalidation (a 2 MiB leaf covers 512 4 KiB TLB entries, so the queued event carries the LargePage reason the shootdown path needs to flush the whole range).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NonCanonical or Unaligned for refused addresses; NotMapped when any walk level or the PD slot is absent; GranularityMismatch when the covering slot is not a 2 MiB leaf (4 KiB mappings present, or a transition entry); InvalidEntry for structurally impossible entries; TlbFull aborts before any mutation; state is unchanged on every error path.
    // CEP:ASSUMES: The unmapping of a range with 4 KiB mappings is refused, not cascaded (demotion is ticket CEP-100).
    // CEP:COST: O(2) levels plus O(2 * 512) worst-case release scans and scrubs.
    // CEP:EVIDENCE: cargo test -p civ-vmm large-page matrix (MEM-c05).
    // CEP:SECURITY: The pre-mutation enqueue is the fail-closed invalidation ordering for the whole 2 MiB range.
    pub fn unmap_2m(&mut self, va: u64) -> Result<(u64, MapFlags), VmmError> {
        if !is_canonical(va) {
            return Err(VmmError::NonCanonical);
        }
        if (va & LARGE_PAGE_OFFSET_MASK) != 0 {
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
        let raw = self.arena.entry(pd, index.pd);
        if raw == EMPTY_ENTRY {
            return Err(VmmError::NotMapped);
        }
        let (pa, flags) = decode(raw)?;
        if !flags.large_page {
            return Err(VmmError::GranularityMismatch);
        }
        self.tlb.enqueue(va, TlbEventKind::LargePage)?;
        self.arena.set_entry(pd, index.pd, EMPTY_ENTRY);
        if self.release_if_empty(pd, pdpt, index.pdpt) {
            self.release_if_empty(pdpt, ROOT_TABLE_INDEX, index.pml4);
        }
        Ok((pa, flags))
    }

    /// Reports the page table under one present, non-large PD slot when
    /// that table is empty; `None` when it holds any occupied slot.
    // CEP:WHAT: Empty-child-table probe for the large-page overlap rule.
    // CEP:WHY: The 2 MiB-over-4 KiB overlap decision must count occupied slots directly from the table (two-source discipline: no shadow occupancy counter to drift), and returning the empty table's index lets the caller release it instead of orphaning it.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards decode's and table_index_of's classifications; returns InvalidEntry for a non-present or large PD slot (structurally impossible here).
    // CEP:ASSUMES: The PD slot is present and non-large (checked by the caller).
    // CEP:COST: O(512) occupancy scan.
    // CEP:EVIDENCE: cargo test -p civ-vmm large-page overlap matrix (MEM-c05).
    // CEP:SECURITY: Occupancy is counted from the entries themselves, so a transition entry under the range refuses the promotion exactly like a live mapping.
    fn empty_child_pt(&self, pd: u32, slot: u16) -> Result<Option<u32>, VmmError> {
        let raw = self.arena.entry(pd, slot);
        let (addr, flags) = decode(raw)?;
        if !flags.present || flags.large_page {
            return Err(VmmError::InvalidEntry);
        }
        let pt = self.arena.table_index_of(addr)?;
        if self.arena.occupied_count(pt) > 0 {
            return Ok(None);
        }
        Ok(Some(pt))
    }
}
