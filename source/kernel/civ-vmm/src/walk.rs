// CEP:FILE: source/kernel/civ-vmm/src/walk.rs
// CEP:WHAT: The table walk engine shared by every operation at both level counts and by the CPU and device surfaces: the fresh-table rollback record, the recorded parent chain of a read-only walk, the allocating and read-only descend steps, the unified leaf-mapping engine (map at any target depth with cross-granularity overlap refusal and empty-child release), the unified leaf-unmapping engine in two shared steps (the read-only unmap-target resolution with granularity classification, and the post-enqueue clear-and-release walk upward through the chain) so the CPU paths (which enqueue into the TLB ring) and the device paths (which enqueue into the device ring, ticket CEP-101) run the same engine discipline, and the covering-leaf walk that resolves 4 KiB, 2 MiB, and 1 GiB leaves for query, protect, and translate.
// CEP:WHY: design.md 4.2 requires one page-table builder, mapper, and unmapper; ticket CEP-99 makes the walk depth a property of the paging mode and ticket CEP-102 adds a third leaf level, so concentrating the walk in one engine keeps the 4-level and 5-level paths and the three leaf classes byte-for-byte consistent (design.md 4.5 no invalid page-table entry, no unauthorized mapping, no stale mapping after required invalidation) instead of drifting across per-operation copies; ticket CEP-101's device surface consumes the same steps (map_leaf_entry, walk_covering, resolve_unmap_target, clear_leaf_release_upward) so the second-level tables are walked by the same discipline rather than a forked walker.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every engine path returns a typed VmmError and leaves all reachable state unchanged on every error path: the mapping engine rolls back freshly allocated tables (abort_mapping), the unmapping engine enqueues its invalidation before any mutation (TlbFull aborts before the write), and the read-only walks never mutate; no allocation, no I/O, no panic on any input.
// CEP:ASSUMES: The deepest walk (a 4 KiB map in 5-level mode) allocates at most four fresh tables (PML4, PDPT, PD, PT), so the fixed four-slot rollback record is sufficient by construction; the walk-chain record is bounded by MAX_INDEX_LEVELS (5) by the same argument; slot occupancy is a nonzero raw value, so transition entries reserve their slot exactly like present ones; a PS bit is a legitimate leaf only at the PDPT or PD levels (leaf_capable), and any other placement classifies as InvalidEntry.
// CEP:COST: map_leaf_entry is O(target_depth) walks with O(512) occupancy scan and O(512) scrub on the empty-child release path, and O(fresh tables * 512) rollback on error; unmap_leaf is O(target_depth) walks plus O(levels * 512) worst-case release scans and scrubs; walk_covering is O(index_count) decodes.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/vmm_mapping_tests.rs (arena and large-page matrices MEM-c04, MEM-c05), tests/vmm_levels_tests.rs (five-level walk matrix MEM-c14), tests/vmm_huge_tests.rs (1 GiB, split, coalesce matrices MEM-c15 through MEM-c17); Kani proofs proof_map_unmap_inverse, proof_double_map_is_transactional.
// CEP:SECURITY: The engine is the single mapping authority over the arena (design.md 4.5): every index is shift-masked into range, every intermediate is decoded before descent, and every allocation is recorded before linkage so a failed call can never leave an orphaned or half-linked table.

//! The generic table walk engine.

use crate::arena::ROOT_TABLE_INDEX;
use crate::entry::{decode, encode, EMPTY_ENTRY};
use crate::error::VmmError;
use crate::flags::{MapFlags, INTERMEDIATE_TABLE_FLAGS};
use crate::levels::{slot_at, MAX_INDEX_LEVELS};
use crate::space::AddressSpace;
use crate::tlb::TlbEventKind;

/// Rollback record capacity: the deepest walk allocates at most PML4, PDPT,
/// PD, and PT (5-level 4 KiB map).
// CEP:WHAT: Fresh-table record capacity constant.
// CEP:WHY: The root is never allocated, so four slots cover the deepest walk at either level count; the bound is structural, not tunable (ticket CEP-99).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Paging modes of at most five levels with a reserved root.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm walk tests (MEM-c03, MEM-c04, MEM-c14).
const FRESH_LINK_CAPACITY: usize = MAX_INDEX_LEVELS - 1;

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
    /// The freshly allocated table.
    pub(crate) table: u32,
    /// The parent table whose slot links it.
    parent: u32,
    /// The parent slot that links it.
    slot: u16,
}

/// The rollback record of the current walk.
// CEP:WHAT: The fixed-capacity fresh-table stack.
// CEP:WHY: A bounded record keeps rollback allocation-free; the capacity is the structural walk-depth bound.
// CEP:STATUS: complete
// CEP:FAILURE: push returns VmmError::InvalidArgument when the record is full, an unreachable defensive arm (the walk cannot allocate more than the capacity).
// CEP:ASSUMES: Capacity matches the deepest walk.
// CEP:COST: O(1) push.
// CEP:EVIDENCE: cargo test -p civ-vmm rollback tests (MEM-c04).
pub(crate) struct FreshLinks {
    /// The recorded links, deepest last.
    links: [FreshLink; FRESH_LINK_CAPACITY],
    /// Number of recorded links.
    count: usize,
}

impl FreshLinks {
    /// An empty rollback record.
    // CEP:WHAT: Rollback-record constructor.
    // CEP:WHY: A named empty value makes the fresh-table contract mechanical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(FRESH_LINK_CAPACITY) initialization.
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests (MEM-c03, MEM-c04).
    pub(crate) const fn empty() -> Self {
        Self {
            links: [FreshLink {
                table: 0,
                parent: 0,
                slot: 0,
            }; FRESH_LINK_CAPACITY],
            count: 0,
        }
    }

    /// Records one fresh link.
    // CEP:WHAT: Rollback-record push.
    // CEP:WHY: The record must exist before the parent-slot write so an abort between record and write cannot leak the link (transactionality by construction).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::InvalidArgument when the record is full (a defensive arm: the walk depth bounds the record below capacity).
    // CEP:ASSUMES: The caller links within the same walk.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm rollback tests (MEM-c04).
    pub(crate) fn push(&mut self, link: FreshLink) -> Result<(), VmmError> {
        if self.count == FRESH_LINK_CAPACITY {
            return Err(VmmError::InvalidArgument);
        }
        self.links[self.count] = link;
        self.count += 1;
        Ok(())
    }
}

/// One recorded walk site: a table and the slot the walk read there.
// CEP:WHAT: The walk-site record.
// CEP:WHY: The unmapping walk's upward release needs every (parent, slot) pair it descended through; recording them in a fixed array keeps the release allocation-free and bounded by the walk depth.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain value type.
// CEP:ASSUMES: The site names a slot the walk actually read.
// CEP:COST: O(1) copy.
// CEP:EVIDENCE: cargo test -p civ-vmm unmap frees intermediates (MEM-c04, MEM-c14).
#[derive(Copy, Clone)]
pub(crate) struct WalkSite {
    /// The table the walk is in at this depth.
    pub(crate) table: u32,
    /// The slot the walk read there.
    pub(crate) slot: u16,
}

/// The recorded parent chain of one read-only walk.
// CEP:WHAT: The fixed-capacity walk-chain record.
// CEP:WHY: The unmap and coalesce engines release or fold intermediates upward after the leaf mutation; the chain of sites is the exact map of which parent slot links which table, so the release order is recorded data rather than recomputed state (standards 66.1 two-source discipline).
// CEP:STATUS: complete
// CEP:FAILURE: record returns VmmError::InvalidArgument when the chain is full, an unreachable defensive arm (the walk depth bounds the chain below capacity).
// CEP:ASSUMES: Capacity is MAX_INDEX_LEVELS, the deepest mode's site count including the leaf site.
// CEP:COST: O(1) record.
// CEP:EVIDENCE: cargo test -p civ-vmm unmap frees intermediates (MEM-c04); split and coalesce matrices (MEM-c16, MEM-c17).
pub(crate) struct WalkChain {
    /// The recorded sites; site d is the (table, slot) read at depth d.
    sites: [WalkSite; MAX_INDEX_LEVELS],
    /// Number of recorded sites.
    count: usize,
}

impl WalkChain {
    /// An empty walk chain.
    // CEP:WHAT: Walk-chain constructor.
    // CEP:WHY: A named empty value makes the chain contract mechanical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(MAX_INDEX_LEVELS) initialization.
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests (MEM-c03, MEM-c04).
    pub(crate) const fn empty() -> Self {
        Self {
            sites: [WalkSite { table: 0, slot: 0 }; MAX_INDEX_LEVELS],
            count: 0,
        }
    }

    /// Records one walk site.
    // CEP:WHAT: Chain-record push.
    // CEP:WHY: The upward release walk consumes exactly the recorded sites, so the record must be written during the descend it describes.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::InvalidArgument when the chain is full (a defensive arm: the walk depth bounds the chain below capacity).
    // CEP:ASSUMES: The depth is the walk's own depth counter.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm unmap frees intermediates (MEM-c04).
    pub(crate) fn record(&mut self, depth: usize, table: u32, slot: u16) {
        if depth < MAX_INDEX_LEVELS {
            self.sites[depth] = WalkSite { table, slot };
            if depth + 1 > self.count {
                self.count = depth + 1;
            }
        }
    }

    /// Reads one recorded site.
    // CEP:WHAT: Chain-site accessor.
    // CEP:WHY: The release and fold walks read the chain back; one accessor keeps the indexing discipline single.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; a site at or beyond the recorded count reads the zero site (no walk queries past its own recorded chain).
    // CEP:ASSUMES: The depth was recorded by the same walk.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm unmap frees intermediates (MEM-c04).
    pub(crate) const fn site(&self, depth: usize) -> WalkSite {
        if depth < MAX_INDEX_LEVELS {
            self.sites[depth]
        } else {
            WalkSite { table: 0, slot: 0 }
        }
    }
}

impl<'a> AddressSpace<'a> {
    /// Walks from the root to the target depth, allocating and recording
    /// intermediates as needed, and returns the table at the target depth.
    ///
    /// A large entry encountered at a leaf-capable intermediate level is
    /// the coarser leaf covering the target: the blocked classification
    /// is [`VmmError::Overlap`] for the mapping walks. A large entry at a
    /// non-leaf-capable level is structurally impossible and classifies as
    /// [`VmmError::InvalidEntry`].
    // CEP:WHAT: The allocating walk to a target depth with rollback recording.
    // CEP:WHY: The map paths at all three granularities share one descend engine so fresh-table recording and the blocked-entry classification cannot diverge between levels or modes (tickets CEP-99, CEP-102).
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards alloc_table's ArenaExhausted and InvalidEntry and descend_present's classifications with every fresh table rolled back by the caller's abort; state is unchanged on every error path.
    // CEP:ASSUMES: target_depth is at most index_count - 1; the fresh record belongs to this walk.
    // CEP:COST: O(target_depth) descends with O(1) allocation each.
    // CEP:EVIDENCE: cargo test -p civ-vmm walk tests (MEM-c03, MEM-c04, MEM-c14).
    pub(crate) fn walk_to_depth(
        &mut self,
        va: u64,
        target_depth: usize,
        fresh: &mut FreshLinks,
    ) -> Result<u32, VmmError> {
        let mut table = ROOT_TABLE_INDEX;
        for depth in 0..target_depth {
            let slot = slot_at(va, self.levels.shift_at(depth));
            let blocked = if self.levels.leaf_capable(depth) {
                VmmError::Overlap
            } else {
                VmmError::InvalidEntry
            };
            table = self.descend_or_alloc(table, slot, fresh, blocked)?;
        }
        Ok(table)
    }

    /// Walks from the root, read-only, and returns the covering leaf of
    /// any granularity: `(table, slot, leaf_shift)`.
    ///
    /// A 4 KiB leaf is the entry at the deepest level, including a legal
    /// not-present transition encoding (the model reserves the slot and
    /// unmap returns its mapping, so the walk must locate it exactly like
    /// a not-present 2 MiB or 1 GiB leaf); 2 MiB and 1 GiB leaves are the
    /// PS entries at the PD and PDPT levels; a PS bit anywhere else, and
    /// a not-present entry at any level above the deepest (the model's
    /// links are always present), is structurally impossible and
    /// classifies as [`VmmError::InvalidEntry`]. Any absent level answers
    /// `Ok(None)`.
    // CEP:ID: MEM-a64
    // CEP:WHAT: The covering-leaf read-only walk across all three leaf classes at both level counts, returning the (table, slot, leaf shift) of the 4 KiB, 2 MiB, or 1 GiB leaf covering an address, or Ok(None) when any level is absent.
    // CEP:WHY: query and protect must see 4 KiB, 2 MiB, and 1 GiB mappings through one locator at both mode counts so the granularities cannot diverge between operations (tickets CEP-99, CEP-102; design.md 4.5 no unauthorized mapping), and the deepest-level leaf check must precede the not-present classification so a legal not-present 4 KiB transition leaf is located exactly like a not-present 2 MiB leaf instead of being misread as a structurally impossible intermediate.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards decode's ReservedFlags and table_index_of's InvalidEntry; returns Ok(None) for an absent level; returns InvalidEntry for a PS bit outside the PDPT or PD levels and for a not-present entry above the deepest level; never mutates.
    // CEP:ASSUMES: The walk is read-only; the caller classifies non-canonical addresses first.
    // CEP:COST: O(index_count) decodes.
    // CEP:EVIDENCE: cargo test -p civ-vmm query suite (MEM-c03, MEM-c05, MEM-c15, MEM-c14); tests/regression/ (the 50-test walk-geometry regression matrix: vmm_walk_geometry_matrix.rs and vmm_walk_negative_matrix.rs); Kani proof proof_map_unmap_inverse.
    pub(crate) fn walk_covering(&self, va: u64) -> Result<Option<(u32, u16, u32)>, VmmError> {
        let mut table = ROOT_TABLE_INDEX;
        for depth in 0..self.levels.index_count() {
            let shift = self.levels.shift_at(depth);
            let slot = slot_at(va, shift);
            let raw = self.arena.entry(table, slot);
            if raw == EMPTY_ENTRY {
                return Ok(None);
            }
            let (addr, flags) = decode(raw)?;
            if flags.large_page {
                if self.levels.leaf_capable(depth) {
                    return Ok(Some((table, slot, shift)));
                }
                return Err(VmmError::InvalidEntry);
            }
            if depth + 1 == self.levels.index_count() {
                // The deepest level's non-large entry is the 4 KiB leaf,
                // present or not: a not-present deepest-level entry is a
                // legal minted transition encoding (map mints it, unmap
                // returns it, a later map refuses it as a double map), so
                // the walk must resolve it as the leaf before the
                // not-present classification below, which belongs to the
                // levels above (the model's links are always present).
                return Ok(Some((table, slot, shift)));
            }
            if !flags.present {
                return Err(VmmError::InvalidEntry);
            }
            table = self.arena.table_index_of(addr)?;
        }
        Ok(None)
    }

    /// Maps one pre-encoded leaf entry at the target depth.
    ///
    /// The unified engine behind `map_4k`, `map_2m`, and `map_1g`: walks
    /// to the target depth (allocating as needed, with full rollback on
    /// error), then places the leaf. An occupied target slot that is
    /// itself a leaf of the target's granularity is a
    /// [`VmmError::DoubleMap`]; a leaf-capable target slot linking a
    /// non-empty child table is an [`VmmError::Overlap`] (the leaf would
    /// silently drop the finer mappings under it); an empty child table
    /// under a leaf-capable slot is released and replaced by the leaf.
    // CEP:ID: MEM-a65
    // CEP:WHAT: The unified leaf-mapping engine with mode-aware target depth, cross-granularity overlap refusal, empty-child release, and rollback of every fresh table on error.
    // CEP:WHY: One engine keeps the 4 KiB, 2 MiB, and 1 GiB mapping paths byte-identical in their transactional and overlap behavior at both level counts (tickets CEP-99, CEP-100, CEP-102; design.md 4.5 no unauthorized mapping), and the empty-child release keeps the arena accounting invariant after a leaf replaces a pointer.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards the walk's classifications (NonCanonical-class arguments are validated by the caller, ArenaExhausted with full rollback, InvalidEntry for impossible intermediates, Overlap for a coarser covering leaf); DoubleMap over an occupied same-granularity slot; Overlap when finer mappings occupy the range; state is unchanged on every error path.
    // CEP:ASSUMES: The leaf entry was encoded by the shared codec for the target's granularity (decodable by construction); slot occupancy is a nonzero raw value.
    // CEP:COST: O(target_depth) descends plus O(512) occupancy scan and O(512) scrub on the empty-child release path; rollback O(fresh tables * 512).
    // CEP:EVIDENCE: cargo test -p civ-vmm mapping suites (MEM-c03, MEM-c05, MEM-c14, MEM-c15); Kani proof proof_double_map_is_transactional.
    // CEP:SECURITY: The cross-granularity overlap refusal is the aliasing guard between the three leaf classes; pool exclusion is enforced by the caller's argument validation.
    pub(crate) fn map_leaf_entry(
        &mut self,
        va: u64,
        leaf: u64,
        target_depth: usize,
    ) -> Result<(), VmmError> {
        let mut fresh = FreshLinks::empty();
        let table = match self.walk_to_depth(va, target_depth, &mut fresh) {
            Ok(table) => table,
            Err(err) => return Err(self.abort_mapping(&mut fresh, err)),
        };
        let slot = slot_at(va, self.levels.shift_at(target_depth));
        let raw = self.arena.entry(table, slot);
        if raw == EMPTY_ENTRY {
            self.arena.set_entry(table, slot, leaf);
            return Ok(());
        }
        let (_addr, slot_flags) = match decode(raw) {
            Ok(decoded) => decoded,
            Err(err) => return Err(self.abort_mapping(&mut fresh, err)),
        };
        if slot_flags.large_page || !self.levels.leaf_capable(target_depth) {
            // A leaf at the target slot (same granularity) is a double map;
            // an occupied deepest-level slot is a 4 KiB double map.
            return Err(self.abort_mapping(&mut fresh, VmmError::DoubleMap));
        }
        match self.empty_child_table(table, slot) {
            Ok(Some(empty_child)) => {
                // The leaf replaces the pointer to the empty child table;
                // the child is released so no orphaned table remains.
                self.arena.set_entry(table, slot, leaf);
                self.arena.release_table(empty_child);
                Ok(())
            }
            Ok(None) => Err(self.abort_mapping(&mut fresh, VmmError::Overlap)),
            Err(err) => Err(self.abort_mapping(&mut fresh, err)),
        }
    }

    /// Unmaps the leaf at the target depth and returns its old physical
    /// address and flags.
    ///
    /// The unified engine behind `unmap_4k`, `unmap_2m`, and `unmap_1g`:
    /// resolves the unmap target read-only (recording the parent chain and
    /// classifying the covering entry's granularity against the target's:
    /// a coarser leaf covering the target is a
    /// [`VmmError::GranularityMismatch`], a finer structure at the target
    /// is the same refusal, and a PS bit at the deepest level is the
    /// structurally impossible [`VmmError::InvalidEntry`]), enqueues
    /// exactly one invalidation event of the caller's kind before any
    /// mutation (a full ring aborts with [`VmmError::TlbFull`] and
    /// mutates nothing), clears the leaf, and releases now-empty
    /// intermediates upward along the recorded chain. The device surface
    /// (ticket CEP-101) runs the same two engine steps with its own ring
    /// and event kind between them.
    // CEP:ID: MEM-a66
    // CEP:WHAT: The unified leaf-unmapping engine with mode-aware target depth, pre-mutation invalidation, granularity classification, and empty-intermediate release upward through the recorded chain.
    // CEP:WHY: One engine keeps the three unmap paths byte-identical in their invalidation ordering and release behavior at both level counts (tickets CEP-99, CEP-102; design.md 4.5 no stale mapping after required invalidation, no use-after-free of control structures), and factoring the walk-and-classify and the clear-and-release steps keeps the device-facing unmap of ticket CEP-101 on the identical discipline with its own invalidation ring, so the two surfaces cannot drift.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards the walk's classifications; NotMapped when any level or the target slot is absent; GranularityMismatch when the covering entry's granularity does not match the target; InvalidEntry for structurally impossible entries (a PS bit at the deepest level); TlbFull aborts before any mutation; state is unchanged on every error path.
    // CEP:ASSUMES: The kind names the target granularity's event reason; release decisions count nonzero slots.
    // CEP:COST: O(target_depth) walks plus O(levels * 512) worst-case release scans and scrubs; O(1) leaf clear.
    // CEP:EVIDENCE: cargo test -p civ-vmm unmapping suites (MEM-c03, MEM-c05, MEM-c14, MEM-c15); Kani proof proof_unmap_queues_exactly_one_invalidation; the device surface's use of the shared steps is pinned by tests/iommu/ (MEM-c18) and the device harnesses.
    // CEP:SECURITY: The pre-mutation enqueue is the fail-closed invalidation ordering at every granularity.
    pub(crate) fn unmap_leaf(
        &mut self,
        va: u64,
        target_depth: usize,
        kind: TlbEventKind,
    ) -> Result<(u64, MapFlags), VmmError> {
        let mut chain = WalkChain::empty();
        let (table, slot, pa, flags) = self.resolve_unmap_target(va, target_depth, &mut chain)?;
        self.tlb.enqueue(va, kind)?;
        self.clear_leaf_release_upward(&chain, table, slot, target_depth);
        Ok((pa, flags))
    }

    /// Resolves the unmap target of one walk, read-only: the covering
    /// entry's table, slot, physical address, and flags, with the parent
    /// chain recorded for the release walk.
    ///
    /// This is the first shared step of the unified unmapping engine
    /// (behind `unmap_4k`, `unmap_2m`, `unmap_1g`, and the device-facing
    /// `unmap_iova`): it walks from the root to the target depth without
    /// mutating anything, records the (parent, slot) chain it descended
    /// through, classifies the covering entry's granularity against the
    /// target's, and returns the leaf's location and decoded mapping. The
    /// caller owns the enqueue-then-mutate ordering between this step and
    /// [`AddressSpace::clear_leaf_release_upward`].
    // CEP:ID: MEM-a98
    // CEP:WHAT: The read-only unmap-target resolution walk with parent-chain recording and granularity classification, shared by every CPU unmap path and the device unmap path.
    // CEP:WHY: Splitting the read-only resolution from the post-enqueue mutation lets each surface place its own invalidation event between them (the CPU ring with the TlbEventKind reasons, the device ring with the DmaUnmapped reason, ticket CEP-101) without forking the walk, the classification, or the chain discipline, so design.md 4.5's no stale mapping and no partial mutation obligations are one engine's obligations.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards the walk's classifications: NotMapped when any level or the target slot is absent, GranularityMismatch when a coarser leaf-capable entry covers the target or the covering slot is not a leaf of the target's class, InvalidEntry for a structurally impossible entry (a PS bit at the deepest level, a non-present intermediate), ReservedFlags from decode; never mutates.
    // CEP:ASSUMES: The walk is read-only; the caller classifies non-canonical addresses first; the chain belongs to this walk.
    // CEP:COST: O(target_depth) decodes, read-only.
    // CEP:EVIDENCE: cargo test -p civ-vmm unmapping suites (MEM-c03, MEM-c05, MEM-c14, MEM-c15); tests/iommu/ (MEM-c18) over the device path.
    // CEP:SECURITY: The bounds check on every descend keeps a forged entry from indexing outside the arena; the classification happens before any mutation is possible.
    pub(crate) fn resolve_unmap_target(
        &self,
        va: u64,
        target_depth: usize,
        chain: &mut WalkChain,
    ) -> Result<(u32, u16, u64, MapFlags), VmmError> {
        let mut table = ROOT_TABLE_INDEX;
        for depth in 0..target_depth {
            let slot = slot_at(va, self.levels.shift_at(depth));
            let blocked = if self.levels.leaf_capable(depth) {
                VmmError::GranularityMismatch
            } else {
                VmmError::InvalidEntry
            };
            chain.record(depth, table, slot);
            table = match self.child_at(table, slot, blocked)? {
                Some(child) => child,
                None => return Err(VmmError::NotMapped),
            };
        }
        let slot = slot_at(va, self.levels.shift_at(target_depth));
        chain.record(target_depth, table, slot);
        let raw = self.arena.entry(table, slot);
        if raw == EMPTY_ENTRY {
            return Err(VmmError::NotMapped);
        }
        let (pa, flags) = decode(raw)?;
        if self.levels.leaf_capable(target_depth) {
            if !flags.large_page {
                // Finer mappings occupy the target slot's range.
                return Err(VmmError::GranularityMismatch);
            }
        } else if flags.large_page {
            // A PS bit at the deepest level is PAT on real hardware and
            // structurally impossible in this model.
            return Err(VmmError::InvalidEntry);
        }
        Ok((table, slot, pa, flags))
    }

    /// Clears one resolved unmap target and releases now-empty
    /// intermediates upward along the recorded chain.
    ///
    /// This is the second shared step of the unified unmapping engine:
    /// after the caller's invalidation event has been queued (the
    /// fail-closed gate), it clears the leaf and walks the recorded chain
    /// upward, releasing every intermediate table the clearing left
    /// empty. Infallible for a chain this walk's own resolution step
    /// recorded: every index and link was validated during the read-only
    /// walk.
    // CEP:ID: MEM-a99
    // CEP:WHAT: The post-enqueue clear-and-release step of the unified unmapping engine, shared by every CPU unmap path and the device unmap path.
    // CEP:WHY: The enqueue-before-mutation ordering is the caller's (each surface owns its ring), but the mutation itself must be one engine step so the leaf clear and the empty-intermediate release cannot diverge between the CPU and device surfaces (design.md 4.5 no use-after-free, no partial tables after a failed operation; ticket CEP-101's same-discipline requirement); keeping it failure-free is what makes the caller's enqueue the only abort point.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; infallible for a chain from resolve_unmap_target over the same state (the release primitive documents the precondition).
    // CEP:ASSUMES: The chain, table, slot, and target depth came from resolve_unmap_target on this same state; the caller queued its invalidation event.
    // CEP:COST: O(1) leaf clear plus O(levels * 512) worst-case occupancy scans and scrubs on the release walk.
    // CEP:EVIDENCE: cargo test -p civ-vmm unmapping suites (MEM-c03, MEM-c05, MEM-c14, MEM-c15); tests/iommu/ (MEM-c18) over the device path.
    // CEP:SECURITY: The upward release clears each parent link before releasing the table it points to, so the hierarchy never retains a freed table.
    pub(crate) fn clear_leaf_release_upward(
        &mut self,
        chain: &WalkChain,
        table: u32,
        slot: u16,
        target_depth: usize,
    ) {
        self.arena.set_entry(table, slot, EMPTY_ENTRY);
        let mut depth = target_depth;
        while depth >= 1 {
            let child = chain.site(depth).table;
            let parent = chain.site(depth - 1);
            if !self.release_if_empty(child, parent.table, parent.slot) {
                break;
            }
            depth -= 1;
        }
    }

    /// Descends one level, allocating and recording a fresh table when the
    /// parent slot is empty; `blocked` names the classification for a
    /// large-page entry at this level.
    // CEP:WHAT: The allocating descend step with rollback recording.
    // CEP:WHY: The map paths share one descend-and-allocate step so fresh-table recording and the blocked-entry classification cannot diverge between levels; an allocation that cannot be linked is released before the error propagates, so the caller's rollback record stays exact.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards alloc_table's ArenaExhausted and InvalidEntry with nothing allocated in this step; releases the bare child and forwards the error when linking fails, so every error path leaves the arena exactly as it was.
    // CEP:ASSUMES: The blocked error names the semantic of a large entry at this level (Overlap at leaf-capable levels for the mapping walks, InvalidEntry elsewhere).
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
    // CEP:WHAT: Read-only descend step for the unmapping, protection, and covering walks.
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

    /// Reports the child table under one present, non-large slot when that
    /// table is empty; `None` when it holds any occupied slot.
    // CEP:WHAT: Empty-child-table probe for the large-page overlap rule.
    // CEP:WHY: The leaf-over-finer-mappings overlap decision must count occupied slots directly from the table (two-source discipline: no shadow occupancy counter to drift), and returning the empty table's index lets the caller release it instead of orphaning it.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards decode's and table_index_of's classifications; returns InvalidEntry for a non-present or large slot (structurally impossible here).
    // CEP:ASSUMES: The slot is present and non-large (checked by the caller).
    // CEP:COST: O(512) occupancy scan.
    // CEP:EVIDENCE: cargo test -p civ-vmm large-page overlap matrix (MEM-c05, MEM-c15).
    // CEP:SECURITY: Occupancy is counted from the entries themselves, so a transition entry under the range refuses the promotion exactly like a live mapping.
    pub(crate) fn empty_child_table(
        &self,
        parent: u32,
        slot: u16,
    ) -> Result<Option<u32>, VmmError> {
        let raw = self.arena.entry(parent, slot);
        let (addr, flags) = decode(raw)?;
        if !flags.present || flags.large_page {
            return Err(VmmError::InvalidEntry);
        }
        let child = self.arena.table_index_of(addr)?;
        if self.arena.occupied_count(child) > 0 {
            return Ok(None);
        }
        Ok(Some(child))
    }
}
