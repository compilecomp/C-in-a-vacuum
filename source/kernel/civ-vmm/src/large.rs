// CEP:FILE: source/kernel/civ-vmm/src/large.rs
// CEP:WHAT: The 2 MiB large-page operations over the address space: mapping a PS-bit leaf at the page-directory level through the shared walk engine (mode-aware target depth, cross-granularity overlap refusal in both directions against the 4 KiB and 1 GiB classes, empty-table release when the leaf replaces a pointer, rollback of every fresh table) and unmapping a large page with pre-mutation invalidation and empty-intermediate release upward.
// CEP:WHY: design.md 4.2 huge-page management; design.md 4.5 no invalid page-table entry and no unauthorized mapping require the overlap detection to be exact: a 4 KiB map under a 2 MiB leaf is refused (a hardware walker would never reach the PT), a 2 MiB map over any occupied 4 KiB slot in the range is refused (the leaf would silently drop those mappings), a 1 GiB leaf covering the range is the coarser covering leaf (Overlap for the map, GranularityMismatch for the unmap), and a 2 MiB map over an existing 2 MiB leaf is a same-granularity double map; routing both operations through the shared engine at the mode's own target depth keeps the 4-level and 5-level paths byte-identical (ticket CEP-99).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: map_2m and unmap_2m return typed VmmErrors for every refused input (non-canonical per the mode, misaligned, unencodable, pool-aliased, occupied, overlapping, absent, granularity-mismatched, ring-full) and leave all reachable state unchanged on every error path; no allocation, no I/O, no panic on any input.
// CEP:ASSUMES: A 2 MiB leaf replaces an empty page-table pointer atomically: the empty table is released and the leaf written in one operation with no observable intermediate state (single-owner discipline); huge-page demotion (splitting a 2 MiB leaf into 4 KiB mappings) and promotion (coalescing 4 KiB mappings into a leaf) are implemented in huge.rs over the same engine (ticket CEP-100); the 1 GiB operations also live in huge.rs (ticket CEP-102).
// CEP:COST: map_2m is O(index_count - 2) walk levels plus O(512) occupancy scan when a page table occupies the target PD slot, plus O(512) scrub when the empty table is released as the leaf replaces its pointer; unmap_2m is O(index_count - 2) walk levels plus O(levels * 512) worst-case release scans and scrubs; the rollback of an aborted map is O(fresh tables * 512).
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/vmm_mapping_tests.rs (large-page matrix MEM-c05), tests/vmm_levels_tests.rs (five-level walk matrix MEM-c14), tests/regression/ (the mode-aware walk-geometry regression matrix, 50 tests); Kani proof proof_map_unmap_inverse covers the shared walk machinery.
// CEP:SECURITY: Cross-granularity refusals prevent both privilege-granting splits (a 2 MiB leaf covering pages whose 4 KiB permissions differed) and mapping loss (a 4 KiB map hidden under a 2 MiB leaf, or a 2 MiB map dropping occupied finer mappings); the pool-exclusion and double-map rules of the shared paths apply unchanged.

//! 2 MiB large-page operations.

use crate::addr::LARGE_PAGE_OFFSET_MASK;
use crate::entry::encode;
use crate::error::VmmError;
use crate::flags::MapFlags;
use crate::levels::LARGE_LEAF_DEPTH_FROM_BOTTOM;
use crate::space::AddressSpace;
use crate::tlb::TlbEventKind;

impl<'a> AddressSpace<'a> {
    /// Maps one 2 MiB large page at the page-directory level.
    ///
    /// Requires a canonical (per this space's mode), 2 MiB-aligned virtual
    /// address, an encodable 2 MiB-aligned physical address outside the
    /// page-table pool, and a flag set that passes validation with
    /// `large_page` clear (the operation sets the PS bit itself; at the PT
    /// level bit 7 is PAT, so a caller-supplied large-page flag would encode
    /// a different mapping than intended). Overlap is refused in both
    /// directions: an existing 2 MiB leaf at the slot is a
    /// [`VmmError::DoubleMap`], a 1 GiB leaf covering the range is an
    /// [`VmmError::Overlap`], and any occupied 4 KiB slot under the range
    /// is an [`VmmError::Overlap`]. A free target slot of an existing page
    /// directory takes the leaf directly with no allocation. When the slot
    /// already links an empty page table, that table is released (the leaf
    /// replaces the pointer), so no orphaned table remains. Any failure
    /// rolls back every table this call allocated.
    // CEP:ID: MEM-a38
    // CEP:WHAT: Maps one 2 MiB large page through the shared walk engine at the mode's page-directory depth, with 2 MiB alignment checks, cross-granularity overlap refusals against the 4 KiB and 1 GiB classes, empty-table release, and rollback.
    // CEP:WHY: design.md 4.2 huge-page management; the exact overlap rules keep the mapping set unambiguous at every granularity (design.md 4.5 no unauthorized mapping), the empty-table release keeps the accounting invariant (no allocated-but-unreachable table) after a leaf replaces a pointer, and the shared engine keeps the 4-level and 5-level geometry identical (ticket CEP-99; the walk regression matrix covers the mode-aware target depth).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the shared argument classifications (InvalidFlags for a large_page argument, NonCanonical or NonCanonical57 per the mode, Unaligned at 2 MiB, InvalidAddress for a misaligned or unencodable pa, PaInPool); InvalidEntry for structurally impossible intermediates; Overlap when a 1 GiB leaf covers the range; DoubleMap over an existing 2 MiB leaf; Overlap when 4 KiB mappings occupy the range; ArenaExhausted with full rollback; state is unchanged on every error path.
    // CEP:ASSUMES: The walk shares the space's validation machinery and the unified leaf-mapping engine; demotion and promotion live in huge.rs (ticket CEP-100).
    // CEP:COST: O(index_count - 2) walk levels plus O(512) occupancy scan and O(512) scrub on the empty-table release path; rollback O(fresh tables * 512).
    // CEP:EVIDENCE: cargo test -p civ-vmm large-page matrix (MEM-c05); five-level walk matrix (MEM-c14); tests/regression/ (the walk-geometry regression matrix).
    // CEP:SECURITY: The both-direction overlap refusal is the aliasing guard between granularities; pool exclusion and double-map refusal are inherited.
    pub fn map_2m(&mut self, va: u64, pa: u64, flags: MapFlags) -> Result<(), VmmError> {
        self.check_va_args(va, flags, LARGE_PAGE_OFFSET_MASK)?;
        if (pa & LARGE_PAGE_OFFSET_MASK) != 0 {
            return Err(VmmError::InvalidAddress);
        }
        self.check_pa_args(pa)?;
        let mut leaf_flags = flags;
        leaf_flags.large_page = true;
        let leaf = encode(pa, leaf_flags)?;
        let target_depth = self.levels.index_count() - LARGE_LEAF_DEPTH_FROM_BOTTOM;
        self.map_leaf_entry(va, leaf, target_depth)
    }

    /// Unmaps one 2 MiB large page and returns its old physical address
    /// and flags.
    ///
    /// Requires a canonical (per this space's mode), 2 MiB-aligned address
    /// whose covering leaf is a 2 MiB page. Exactly one invalidation event
    /// (`LargePage`) is queued before the entry is cleared; a full ring
    /// aborts with [`VmmError::TlbFull`] and mutates nothing. Newly empty
    /// intermediates are released upward through the recorded walk chain
    /// (PD, then PDPT, then the PML4-level table in 5-level mode; the root
    /// is never released).
    // CEP:ID: MEM-a39
    // CEP:WHAT: Unmaps one 2 MiB large page transactionally through the shared walk engine at the mode's page-directory depth: queues exactly one LargePage invalidation before mutation, clears the leaf, and releases now-empty intermediates upward.
    // CEP:WHY: design.md 4.2 page unmapper at huge-page granularity; design.md 4.5 no stale mapping after required invalidation (a 2 MiB leaf covers 512 4 KiB TLB entries, so the queued event carries the LargePage reason the shootdown path needs to flush the whole range); the shared engine keeps the invalidation ordering and the empty-intermediate release byte-identical with the 4 KiB and 1 GiB paths at both mode counts (tickets CEP-99, CEP-102).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NonCanonical or NonCanonical57 (per the mode) for refused addresses; Unaligned for a non-2 MiB-aligned address; NotMapped when any walk level or the PD slot is absent; GranularityMismatch when a 1 GiB leaf covers the address or the covering slot is not a 2 MiB leaf (4 KiB mappings present, or a transition entry); InvalidEntry for structurally impossible entries; TlbFull aborts before any mutation; state is unchanged on every error path.
    // CEP:ASSUMES: The unmapping of a range with 4 KiB mappings is refused, not cascaded (demotion is split_leaf_2m in huge.rs, ticket CEP-100).
    // CEP:COST: O(index_count - 2) walk levels plus O(levels * 512) worst-case release scans and scrubs.
    // CEP:EVIDENCE: cargo test -p civ-vmm large-page matrix (MEM-c05); five-level walk matrix (MEM-c14); tests/regression/ (the walk-geometry regression matrix).
    // CEP:SECURITY: The pre-mutation enqueue is the fail-closed invalidation ordering for the whole 2 MiB range.
    pub fn unmap_2m(&mut self, va: u64) -> Result<(u64, MapFlags), VmmError> {
        if !self.levels.is_canonical(va) {
            return Err(self.levels.canonical_error());
        }
        if (va & LARGE_PAGE_OFFSET_MASK) != 0 {
            return Err(VmmError::Unaligned);
        }
        let target_depth = self.levels.index_count() - LARGE_LEAF_DEPTH_FROM_BOTTOM;
        self.unmap_leaf(va, target_depth, TlbEventKind::LargePage)
    }
}
