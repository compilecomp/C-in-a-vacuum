// CEP:FILE: source/kernel/civ-vmm/src/huge.rs
// CEP:WHAT: The 1 GiB leaf operations (map and unmap at the PDPT level) and the huge-page demotion and promotion pair at both coarse classes: the public split_leaf_2m, split_leaf_1g, coalesce_pages_2m, and coalesce_pages_1g over the shared engines split_leaf_at_depth, coalesce_pages_at_depth, and walk_to_leaf_table, each transactional with exactly one pre-mutation TLB event.
// CEP:WHY: design.md 4.2 huge-page leaf management and tickets CEP-100 and CEP-102: the 1 GiB class completes the three-granularity mapping surface (the PS bit at level three), demotion and promotion must be neutral (neither grants nor hides any reachability the range did not already have, design.md 4.5 no unauthorized mapping), and every mutation must queue its invalidation before it happens (design.md 4.5 no stale mapping after required invalidation), so the split pre-validates its whole 512-entry child run while still read-only, then allocates, queues, fills, and links in one store, and the coalesce inspects the whole range before the one-slot leaf swap, leaving no observable intermediate state and no partial table on any failure path.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed VmmError and leaves all reachable state unchanged on every error path: the split releases its fresh table byte-identically when the ring refuses the event or a defensive arm fires, and the coalesce mutates nothing unless every one of the 512 range slots passed the uniform, contiguous, aligned inspection; no allocation survives a failed call, no I/O, no panic on any input.
// CEP:ASSUMES: The leaf levels are named by the mode-independent depth constants (the PDPT for 1 GiB, the PD for 2 MiB); the class mask, the child stride, and the child PS placement are derived from the mode's walk geometry at the target depth, so the 2 MiB and 1 GiB paths cannot drift; a decoded large leaf whose physical base is not aligned to its class is structurally impossible in minted state and classifies as InvalidEntry rather than being split at a misaligned base; child flags reproduce the leaf's permission bits exactly, with only the PS placement moved to the child class, so the cumulative translation and permissions of the range are invariant across the split and the coalesce (ticket CEP-100); the released child table of a coalesce is scrubbed by the arena's release primitive.
// CEP:COST: map_1g and unmap_1g share the walk engine's O(index_count) cost with O(512) scans on the empty-child release paths; split is O(target_depth) read-only walk plus a read-only O(512) child-run pre-validation, one allocation, one O(512) fill, and one O(512) scrub on the abort path; coalesce is O(target_depth) walk plus O(512) inspection plus one O(512) scrub on success; not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/vmm_1g_tests.rs (1 GiB leaf matrix MEM-c15) and tests/vmm_huge_tests.rs (split matrix MEM-c16, coalesce matrix MEM-c17); Kani harnesses in src/proofs_huge.rs; entries in verification/proof-registry.json.
// CEP:SECURITY: The split and coalesce are the granularity-changing surface of the mapping authority (design.md 4.2, 4.5, 9.2; threat model TM-2): a split never widens permissions (child flags are the leaf's flags verbatim), a coalesce never narrows or widens them (the uniformity precondition requires all 512 flags equal), and both refuse before mutation when the invalidation ring is full, so no stale translation of either granularity can survive the operation.

//! 1 GiB leaves, huge-page demotion (split), and promotion (coalesce).

use crate::arena::ROOT_TABLE_INDEX;
use crate::entry::{decode, encode, EMPTY_ENTRY, ENTRIES_PER_TABLE};
use crate::error::VmmError;
use crate::flags::{MapFlags, INTERMEDIATE_TABLE_FLAGS};
use crate::levels::{slot_at, HUGE_LEAF_DEPTH_FROM_BOTTOM, LARGE_LEAF_DEPTH_FROM_BOTTOM};
use crate::space::AddressSpace;
use crate::tlb::TlbEventKind;

impl<'a> AddressSpace<'a> {
    /// Maps one 1 GiB huge page at the PDPT level.
    ///
    /// Requires a canonical (per this space's mode), 1 GiB-aligned virtual
    /// address, a 1 GiB-aligned encodable physical address outside the
    /// page-table pool, and a flag set that passes validation with
    /// `large_page` clear (the operation sets the PS bit itself, so a
    /// caller-supplied large-page flag would encode a different mapping
    /// than intended). Overlap is refused in both directions: an existing
    /// 1 GiB leaf at the slot is a [`VmmError::DoubleMap`], a 2 MiB leaf
    /// or any occupied 4 KiB mapping under the range is an
    /// [`VmmError::Overlap`], and a 4 KiB map under the placed leaf is
    /// refused by the walk engine's covering-leaf classification. An
    /// empty child table under the slot is released and replaced by the
    /// leaf so no orphaned table remains. Any failure rolls back every
    /// table this call allocated.
    // CEP:ID: MEM-a69
    // CEP:WHAT: Maps one 1 GiB leaf with the mode-aware unified engine: 1 GiB alignment gates on both addresses, cross-granularity overlap refusals against 2 MiB and 4 KiB mappings, empty-child release, and rollback.
    // CEP:WHY: ticket CEP-102 requires the third leaf class (PS at level three) with the same transactional and overlap discipline the 4 KiB and 2 MiB classes already enforce (design.md 4.2, 4.5 no unauthorized mapping); routing through the one walk engine keeps the three classes byte-identical in behavior at both level counts (ticket CEP-99).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the shared argument classifications (InvalidFlags for a large_page argument, NonCanonical or NonCanonical57, Unaligned at 1 GiB, InvalidAddress for a misaligned or unencodable pa, PaInPool); InvalidEntry for structurally impossible intermediates; DoubleMap over an existing 1 GiB leaf; Overlap when 2 MiB or 4 KiB mappings occupy the range; ArenaExhausted with full rollback; state is unchanged on every error path.
    // CEP:ASSUMES: The leaf entry is minted by the shared 1 GiB codec (decodable by construction); the walk engine's leaf-capable classification names this level.
    // CEP:COST: O(index_count - HUGE_LEAF_DEPTH_FROM_BOTTOM) descends plus O(512) occupancy scan and O(512) scrub on the empty-child release path; rollback O(fresh tables * 512).
    // CEP:EVIDENCE: cargo test -p civ-vmm 1 GiB leaf matrix (MEM-c15).
    // CEP:SECURITY: The both-direction overlap refusal is the aliasing guard between the 1 GiB class and the two finer classes; pool exclusion is enforced by the shared argument validation.
    pub fn map_1g(&mut self, va: u64, pa: u64, flags: MapFlags) -> Result<(), VmmError> {
        self.check_va_args(va, flags, self.class_mask_at(HUGE_LEAF_DEPTH_FROM_BOTTOM))?;
        self.check_pa_args(pa)?;
        let leaf = encode_1g(pa, flags)?;
        let target_depth = self.levels.index_count() - HUGE_LEAF_DEPTH_FROM_BOTTOM;
        self.map_leaf_entry(va, leaf, target_depth)
    }

    /// Unmaps one 1 GiB huge page and returns its old physical address
    /// and flags.
    ///
    /// Requires a canonical (per this space's mode), 1 GiB-aligned
    /// address with a mapped 1 GiB leaf. Exactly one invalidation event
    /// (`HugePage`) is queued before the entry is cleared; a full ring
    /// aborts with [`VmmError::TlbFull`] and mutates nothing. A 2 MiB or
    /// 4 KiB covering structure is a [`VmmError::GranularityMismatch`].
    /// Newly empty intermediates are released upward along the recorded
    /// walk chain exactly as the 4 KiB and 2 MiB unmaps do.
    // CEP:ID: MEM-a70
    // CEP:WHAT: Unmaps one 1 GiB leaf transactionally through the unified engine: queues exactly one HugePage invalidation before mutation, clears the leaf, and releases now-empty intermediates upward.
    // CEP:WHY: ticket CEP-102 completes the unmap surface at the third granularity; sharing the engine keeps the invalidation ordering and the empty-intermediate release identical across the three classes at both level counts (design.md 4.5 no stale mapping after required invalidation).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NonCanonical or NonCanonical57 for refused addresses; Unaligned for 1 GiB misalignment; NotMapped when any level or the leaf is absent; GranularityMismatch when finer mappings cover the address; InvalidEntry for structurally impossible entries; TlbFull aborts before any mutation; state is unchanged on every error path.
    // CEP:ASSUMES: The HugePage event kind names this granularity's invalidation reason.
    // CEP:COST: O(index_count) walk plus O(levels * 512) worst-case release scans and scrubs; O(1) leaf clear.
    // CEP:EVIDENCE: cargo test -p civ-vmm 1 GiB leaf matrix (MEM-c15).
    // CEP:SECURITY: The pre-mutation enqueue is the fail-closed invalidation ordering at the third granularity.
    pub fn unmap_1g(&mut self, va: u64) -> Result<(u64, MapFlags), VmmError> {
        if !self.levels.is_canonical(va) {
            return Err(self.levels.canonical_error());
        }
        if (va & self.class_mask_at(HUGE_LEAF_DEPTH_FROM_BOTTOM)) != 0 {
            return Err(VmmError::Unaligned);
        }
        let target_depth = self.levels.index_count() - HUGE_LEAF_DEPTH_FROM_BOTTOM;
        self.unmap_leaf(va, target_depth, TlbEventKind::HugePage)
    }

    /// Splits one 2 MiB leaf into 512 identical 4 KiB mappings.
    ///
    /// The leaf covering `va` must be a present-or-transition 2 MiB leaf
    /// at the page-directory level (a finer covering structure is a
    /// [`VmmError::GranularityMismatch`], a coarser 1 GiB leaf is the
    /// same refusal, an absent level is [`VmmError::NotMapped`]). The
    /// child page table is allocated and fully written with the 512
    /// children (physical base plus one 4 KiB frame per slot, the leaf's
    /// flag set verbatim with the PS bit cleared) before the directory
    /// slot is swapped from the leaf to the child link, so the split is
    /// one observable mutation. Exactly one `Split` invalidation event is
    /// queued for `va` before the slot swap; a full ring aborts with
    /// [`VmmError::TlbFull`], the fresh child table is released
    /// byte-identically, and the leaf is untouched. The cumulative
    /// translation and permissions of the 2 MiB range are invariant.
    // CEP:ID: MEM-a71
    // CEP:WHAT: Demotes one 2 MiB leaf to 512 identical 4 KiB mappings transactionally: read-only whole-run pre-validation, full child-table construction before the one-slot link swap, one pre-swap Split invalidation, and byte-identical release on every failure path.
    // CEP:WHY: ticket CEP-100 requires huge-page demotion whose range semantics are neutral (design.md 4.5 no unauthorized mapping: the children carry the leaf's flags verbatim, so the split cannot widen or narrow reachability) and whose failure paths leave the hierarchy exactly as it was (no orphaned or half-written child), which the pre-validate-then-build-then-swap order discharges by construction.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NonCanonical or NonCanonical57, Unaligned at 2 MiB, NotMapped, GranularityMismatch (finer or coarser covering), InvalidEntry for a structurally impossible leaf (a misaligned physical base or an undecodable entry), ArenaExhausted before any write, ReservedFlags or InvalidFlags when a child encoding is refused (a crafted arena), TlbFull with the child released and nothing mutated; state is unchanged on every error path.
    // CEP:ASSUMES: The leaf's flag set is encodable for 4 KiB children (minted leaves are; a crafted arena with an unencodable set fails closed); the shared engine derives the class mask, the 4 KiB child stride, and the child PS placement from the mode's walk geometry.
    // CEP:COST: O(index_count) read-only walk plus one O(512) pre-validation, one allocation, one O(512) fill, and one O(512) scrub on the abort path; not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-vmm split matrix (MEM-c16); Kani proof proof_split_leaf_2m_neutral.
    // CEP:SECURITY: The child flags are the leaf's flags verbatim, so the split grants no permission the leaf did not carry; the pre-swap enqueue keeps the demotion visible to the shootdown path before any translation changes.
    pub fn split_leaf_2m(&mut self, va: u64) -> Result<(), VmmError> {
        let target_depth = self.levels.index_count() - LARGE_LEAF_DEPTH_FROM_BOTTOM;
        self.split_leaf_at_depth(va, target_depth)
    }

    /// Splits one 1 GiB leaf into 512 identical 2 MiB leaves.
    ///
    /// The leaf covering `va` must be a 1 GiB leaf at the PDPT level (a
    /// 2 MiB or 4 KiB covering structure is a
    /// [`VmmError::GranularityMismatch`], an absent level is
    /// [`VmmError::NotMapped`]). The child page directory is allocated
    /// and fully written with 512 2 MiB leaves (physical base plus one 2
    /// MiB frame per slot, the leaf's flag set verbatim with the PS bit
    /// set, because the children are themselves large leaves) before the
    /// PDPT slot is swapped to the child link. Exactly one `Split`
    /// invalidation event is queued before the swap; a full ring aborts
    /// transactionally. The cumulative translation and permissions of the
    /// 1 GiB range are invariant.
    // CEP:ID: MEM-a72
    // CEP:WHAT: Demotes one 1 GiB leaf to 512 identical 2 MiB leaves transactionally over the same read-only pre-validation, build-then-swap discipline.
    // CEP:WHY: ticket CEP-100 extends demotion to the 1 GiB pair (with ticket CEP-102's class); the children are still large leaves at the page-directory level, so the physical stride is one 2 MiB frame and the PS bit stays set, keeping the range's reachability exactly what the 1 GiB leaf carried (design.md 4.5 no unauthorized mapping).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NonCanonical or NonCanonical57, Unaligned at 1 GiB, NotMapped, GranularityMismatch (finer or coarser covering), InvalidEntry for a structurally impossible leaf (a misaligned physical base), ArenaExhausted before any write, ReservedFlags or InvalidFlags on a refused child encoding, TlbFull with the child released and nothing mutated; state is unchanged on every error path.
    // CEP:ASSUMES: The leaf's flag set is encodable for 2 MiB children; the shared engine derives the 2 MiB child stride and keeps the PS bit set at the child level.
    // CEP:COST: O(index_count) read-only walk plus one O(512) pre-validation, one allocation, one O(512) fill, and one O(512) scrub on the abort path; not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-vmm split matrix (MEM-c16).
    // CEP:SECURITY: The child flags are the leaf's flags verbatim; the pre-swap enqueue keeps the demotion visible to the shootdown path.
    pub fn split_leaf_1g(&mut self, va: u64) -> Result<(), VmmError> {
        let target_depth = self.levels.index_count() - HUGE_LEAF_DEPTH_FROM_BOTTOM;
        self.split_leaf_at_depth(va, target_depth)
    }

    /// Coalesces 512 uniform, contiguous, aligned 4 KiB mappings into one
    /// 2 MiB leaf and returns the minted leaf's physical address and
    /// flags.
    ///
    /// The range base `va` must be canonical and 2 MiB-aligned, and the
    /// page-directory slot must link a page table whose 512 entries are
    /// all occupied, decode successfully, carry exactly equal flag sets,
    /// and map a physically contiguous run starting at a 2 MiB-aligned
    /// base with one 4 KiB frame per slot. Any deviation (an empty slot,
    /// divergent flags, a non-contiguous or misaligned run, a slot that
    /// is already a leaf, or a coarser leaf covering the range) is the
    /// typed [`VmmError::NotCoalescible`] or
    /// [`VmmError::GranularityMismatch`] refusal with nothing mutated.
    /// On success exactly one `Coalesce` invalidation event is queued
    /// for `va` before the directory slot is swapped from the child link
    /// to the leaf, and the child table is released. The cumulative
    /// translation and permissions of the range are invariant.
    // CEP:ID: MEM-a73
    // CEP:WHAT: Promotes an exactly uniform, contiguous, aligned 512-mapping range of 4 KiB pages into one 2 MiB leaf, returning the leaf's base and flags, with whole-range verification before the one-slot swap and one pre-swap Coalesce invalidation.
    // CEP:WHY: ticket CEP-100 requires promotion that cannot silently drop or merge divergent mappings (design.md 4.5 no unauthorized mapping): the uniform, contiguous, aligned inspection over all 512 slots is the exact precondition under which one leaf translates the range identically to the 512 pages, so the promotion is neutral by construction.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NonCanonical or NonCanonical57, Unaligned at 2 MiB, NotMapped when the walk level is absent, GranularityMismatch when a coarser leaf covers the range or the slot already holds a 2 MiB leaf, InvalidEntry for structurally impossible entries (a PS bit at the page-table level, a non-present intermediate), NotCoalescible when the range is not exactly 512 uniform contiguous aligned mappings, ReservedFlags on an undecodable entry, TlbFull before any mutation; state is unchanged on every error path.
    // CEP:ASSUMES: The 512 children are inspected directly from the table (two-source discipline: no shadow summary); transition entries participate exactly like present ones (their dormant flag set is the uniformity input).
    // CEP:COST: O(index_count) walk plus O(ENTRIES_PER_TABLE) inspection plus, on success, one O(ENTRIES_PER_TABLE) scrub for the released child; not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-vmm coalesce matrix (MEM-c17); Kani proofs proof_coalesce_2m_neutral and proof_coalesce_refuses_nonuniform.
    // CEP:SECURITY: The whole-range precondition is the guard against privilege changes: no coalesce can complete unless every child carried the same flag set, so the leaf grants exactly the permissions the range already had.
    pub fn coalesce_pages_2m(&mut self, va: u64) -> Result<(u64, MapFlags), VmmError> {
        let target_depth = self.levels.index_count() - LARGE_LEAF_DEPTH_FROM_BOTTOM;
        self.coalesce_pages_at_depth(va, target_depth)
    }

    /// Coalesces 512 uniform, contiguous, aligned 2 MiB leaves into one
    /// 1 GiB leaf and returns the minted leaf's physical address and
    /// flags.
    ///
    /// The range base `va` must be canonical and 1 GiB-aligned, and the
    /// PDPT slot must link a page directory whose 512 entries are all
    /// occupied 2 MiB leaves carrying exactly equal flag sets and mapping
    /// a physically contiguous run starting at a 1 GiB-aligned base with
    /// one 2 MiB frame per slot. Any deviation, including finer 4 KiB
    /// mappings under part of the range, is the typed
    /// [`VmmError::NotCoalescible`] refusal with nothing mutated. On
    /// success exactly one `Coalesce` invalidation event is queued for
    /// `va` before the PDPT slot is swapped to the 1 GiB leaf, and the
    /// child directory is released. The cumulative translation and
    /// permissions of the range are invariant.
    // CEP:ID: MEM-a74
    // CEP:WHAT: Promotes an exactly uniform, contiguous, aligned 512-leaf range of 2 MiB leaves into one 1 GiB leaf over the same whole-range verification and one-slot swap discipline, returning the leaf's base and flags.
    // CEP:WHY: ticket CEP-100 extends promotion to the 1 GiB pair (with ticket CEP-102's class); the 2 MiB children must each be PS-set leaves mapping one contiguous 2 MiB-strided run, which is exactly the range one 1 GiB leaf translates identically, so the promotion stays neutral (design.md 4.5 no unauthorized mapping).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NonCanonical or NonCanonical57, Unaligned at 1 GiB, NotMapped, GranularityMismatch when a coarser leaf covers the range, InvalidEntry for structurally impossible entries, NotCoalescible when the range is not exactly 512 uniform contiguous aligned 2 MiB leaves (including a finer 4 KiB structure or an already-coalesced slot), ReservedFlags on an undecodable entry, TlbFull before any mutation; state is unchanged on every error path.
    // CEP:ASSUMES: The children are inspected directly from the directory; the 1 GiB leaf is minted by the shared codec after the base alignment check.
    // CEP:COST: O(index_count) walk plus O(ENTRIES_PER_TABLE) inspection plus one O(ENTRIES_PER_TABLE) scrub on success; not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-vmm coalesce matrix (MEM-c17).
    // CEP:SECURITY: The whole-range precondition is the privilege-change guard at the third granularity.
    pub fn coalesce_pages_1g(&mut self, va: u64) -> Result<(u64, MapFlags), VmmError> {
        let target_depth = self.levels.index_count() - HUGE_LEAF_DEPTH_FROM_BOTTOM;
        self.coalesce_pages_at_depth(va, target_depth)
    }

    /// Walks from the root, read-only, down to the table that holds the
    /// target slot for a split or a coalesce, at either coarse
    /// granularity.
    ///
    /// A large entry at a leaf-capable level above the target is the
    /// coarser covering leaf and classifies as a
    /// [`VmmError::GranularityMismatch`]; a large entry anywhere else is
    /// structurally impossible ([`VmmError::InvalidEntry`]); an absent
    /// level is [`VmmError::NotMapped`]. The target depth must name a
    /// leaf-capable level above the deepest one (the 2 MiB or 1 GiB leaf
    /// level of this space's mode), else
    /// [`VmmError::InvalidArgument`]. Never mutates anything.
    // CEP:ID: MEM-a77
    // CEP:WHAT: The read-only walk to the table that holds a coarse-leaf target slot, shared by the demotion and promotion engines at both granularities and both mode counts.
    // CEP:WHY: Sharing one descend keeps the split and coalesce paths' blocked-entry and absence classifications identical across both granularities and both mode counts (standards 23.6.1 no duplicated checks; tickets CEP-99, CEP-100), and the depth gate keeps the public surface exactly the two coarse classes.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidArgument for a target depth outside the two coarse leaf classes, NotMapped when any level is absent, GranularityMismatch at a coarser leaf-capable level, InvalidEntry for a structurally impossible entry, and forwards decode's ReservedFlags; never mutates.
    // CEP:ASSUMES: The walk is read-only; intermediates are always present in minted state; the caller classifies the address's canonicality and alignment for its own class.
    // CEP:COST: O(target_depth) read-only descends, each one decode plus one bounds check; not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-vmm split and coalesce matrices (MEM-c16, MEM-c17); tests/regression/ (the walk-geometry regression matrix).
    // CEP:SECURITY: The bounds check on every descend keeps a forged entry from indexing outside the arena.
    pub fn walk_to_leaf_table(&self, va: u64, target_depth: usize) -> Result<u32, VmmError> {
        if target_depth + 1 >= self.levels.index_count() || !self.levels.leaf_capable(target_depth)
        {
            return Err(VmmError::InvalidArgument);
        }
        let mut table = ROOT_TABLE_INDEX;
        for depth in 0..target_depth {
            let slot = slot_at(va, self.levels.shift_at(depth));
            let blocked = if self.levels.leaf_capable(depth) {
                VmmError::GranularityMismatch
            } else {
                VmmError::InvalidEntry
            };
            table = match self.child_at(table, slot, blocked)? {
                Some(child) => child,
                None => return Err(VmmError::NotMapped),
            };
        }
        Ok(table)
    }

    /// The shared demotion engine behind `split_leaf_2m` and
    /// `split_leaf_1g`: resolves the leaf's slot, validates the leaf (a
    /// large entry of the named class with a class-aligned base),
    /// pre-validates the whole 512-entry child run while still
    /// read-only, allocates the fresh child table, queues exactly one
    /// `Split` event, fills all 512 children, and links the table in one
    /// store.
    ///
    /// Every failure releases the fresh table so the arena comes back
    /// byte-identical. The class mask, the child stride, and the child PS
    /// placement are derived from the mode's walk geometry at the target
    /// depth (the 2 MiB class splits into 4 KiB children with the PS bit
    /// cleared; the 1 GiB class splits into 2 MiB leaves with the PS bit
    /// set), so the two granularities share one engine and cannot drift.
    // CEP:ID: MEM-a75
    // CEP:WHAT: The demotion engine: depth-gated read-only leaf resolution and validation, read-only whole-run pre-validation, then alloc, enqueue, fill, and the one-store link, with byte-identical release on every failure path.
    // CEP:WHY: One engine keeps the 2 MiB and 1 GiB demotions identical in their transactional structure (ticket CEP-100; design.md 4.5 no stale mapping after required invalidation and no partial tables after a failed operation); the whole-run pre-validation before the allocation makes the fill loop failure-free by construction, so the only observable mutation is the final store.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards walk_to_leaf_table's classifications (InvalidArgument for a depth outside the coarse classes, NotMapped, GranularityMismatch, InvalidEntry, ReservedFlags); returns InvalidEntry for a leaf entry that is not large or whose decoded base is off the class alignment; returns the pre-validation's child-encoding refusals (InvalidAddress for a run that would leave the encodable window, InvalidFlags) with zero mutations; forwards ArenaExhausted before any write; forwards TlbFull from the enqueue with the fresh table released and nothing mutated; the frame-address and link encodings are infallible for an allocated child and the validated flag constant (defensive error arms that release the child).
    // CEP:ASSUMES: The child flags are the leaf's flags with only the PS placement moved to the child class; checked_mul and checked_add in the child-run loops are fail-closed detectors, unreachable for a class-aligned in-window base.
    // CEP:COST: O(target_depth) read-only walk, one O(512) pre-validation, one allocation, one O(512) fill, one O(512) scrub on the abort path; not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-vmm split matrix (MEM-c16); Kani proofs proof_split_leaf_2m_neutral, proof_split_leaf_1g_neutral, and proof_split_tlb_full_is_transactional.
    // CEP:SECURITY: The enqueue lands before the only reachable mutation (the link store); nothing reachable changes before it.
    pub fn split_leaf_at_depth(&mut self, va: u64, target_depth: usize) -> Result<(), VmmError> {
        if !self.levels.is_canonical(va) {
            return Err(self.levels.canonical_error());
        }
        let leaf_shift = match self.coarse_leaf_shift(target_depth) {
            Some(shift) => shift,
            None => return Err(VmmError::InvalidArgument),
        };
        let class_mask = (1u64 << leaf_shift) - 1;
        if (va & class_mask) != 0 {
            return Err(VmmError::Unaligned);
        }
        let table = self.walk_to_leaf_table(va, target_depth)?;
        let slot = slot_at(va, leaf_shift);
        let raw = self.arena.entry(table, slot);
        if raw == EMPTY_ENTRY {
            return Err(VmmError::NotMapped);
        }
        let (pa, flags) = decode(raw)?;
        if !flags.large_page {
            // A child-table link occupies the slot: the range is finer
            // than the requested split class.
            return Err(VmmError::GranularityMismatch);
        }
        if (pa & class_mask) != 0 {
            // A decoded base off the class alignment is structurally
            // impossible in minted state (both map paths gate the
            // alignment at mint time), so a crafted arena entry is
            // classified, never split.
            return Err(VmmError::InvalidEntry);
        }
        let child_shift = self.levels.shift_at(target_depth + 1);
        let child_stride = 1u64 << child_shift;
        let child_large = self.levels.leaf_capable(target_depth + 1);
        let mut child_flags = flags;
        child_flags.large_page = child_large;
        // The read-only whole-run pre-validation: every child address
        // must stay inside the encodable window and every child entry
        // must encode, with zero mutations so far.
        for offset in 0..ENTRIES_PER_TABLE {
            let stride = match (offset as u64).checked_mul(child_stride) {
                Some(product) => product,
                None => return Err(VmmError::InvalidEntry),
            };
            let child_pa = match pa.checked_add(stride) {
                Some(sum) => sum,
                None => return Err(VmmError::InvalidEntry),
            };
            encode(child_pa, child_flags)?;
        }
        // Commit sequence: allocate, enqueue, fill, link. The enqueue is
        // the fail-closed gate before the only reachable mutation.
        let child = self.arena.alloc_table()?;
        if let Err(err) = self.tlb.enqueue(va, TlbEventKind::Split) {
            self.arena.release_table(child);
            return Err(err);
        }
        for offset in 0..ENTRIES_PER_TABLE {
            let stride = match (offset as u64).checked_mul(child_stride) {
                Some(product) => product,
                None => {
                    self.arena.release_table(child);
                    return Err(VmmError::InvalidEntry);
                }
            };
            let child_pa = match pa.checked_add(stride) {
                Some(sum) => sum,
                None => {
                    self.arena.release_table(child);
                    return Err(VmmError::InvalidEntry);
                }
            };
            match encode(child_pa, child_flags) {
                Ok(entry) => self.arena.set_entry(child, offset as u16, entry),
                Err(err) => {
                    self.arena.release_table(child);
                    return Err(err);
                }
            }
        }
        let frame = match self.arena.frame_address(child) {
            Ok(frame) => frame,
            Err(err) => {
                self.arena.release_table(child);
                return Err(err);
            }
        };
        let link = match encode(frame, INTERMEDIATE_TABLE_FLAGS) {
            Ok(link) => link,
            Err(err) => {
                self.arena.release_table(child);
                return Err(err);
            }
        };
        self.arena.set_entry(table, slot, link);
        Ok(())
    }

    /// The shared promotion engine behind `coalesce_pages_2m` and
    /// `coalesce_pages_1g`: resolves the target slot, requires it to
    /// link a present child table, and scans all 512 child entries
    /// (every slot occupied, every entry decoding, every flag set equal
    /// to the first, every physical address exactly the first plus the
    /// slot times the stride, and the base aligned to the leaf class).
    ///
    /// The leaf is encoded before any mutation, one `Coalesce` event is
    /// queued, the pointer is replaced in one store, and the folded
    /// table is scrubbed on release. Returns the minted leaf's base
    /// physical address and flags. The class mask, the child stride, and
    /// the child PS expectation are derived from the mode's walk
    /// geometry at the target depth.
    // CEP:ID: MEM-a76
    // CEP:WHAT: The promotion engine: depth-gated slot resolution requiring a present child link, the whole-range uniformity, contiguity, and alignment scan, the read-only leaf mint, then enqueue, the one-store swap, and the scrubbed child release, returning the leaf's base and flags.
    // CEP:WHY: ticket CEP-100's precondition is the exactness proof of promotion neutrality: one leaf translates the range identically to the 512 children only when every flag set is equal, every physical step is the frame stride, and the base is class-aligned, so the inspection is over the entries themselves with no summary state to drift (standards 66.1), and encoding the leaf while still read-only means every refusal happens with zero mutations.
    // CEP:STATUS: complete
    // CEP:FAILURE: Forwards walk_to_leaf_table's classifications; returns NotMapped for an absent slot, GranularityMismatch when the slot already holds a leaf of the target class or a coarser leaf covers the range, NotCoalescible when the range is not exactly 512 uniform contiguous aligned children, InvalidEntry for a not-present intermediate or a misplaced PS bit, ReservedFlags from decode, and TlbFull before the mutation; state is unchanged on every error path.
    // CEP:ASSUMES: The expected-address computation uses checked arithmetic, making a non-contiguous or overflowing run a typed refusal rather than a silent wrap; transition entries participate exactly like present ones.
    // CEP:COST: O(target_depth) read-only walk, one O(512) uniformity scan, O(1) enqueue, store, and scrubbed release; not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-vmm coalesce matrix (MEM-c17); Kani proofs proof_coalesce_refusal_is_transactional and proof_coalesce_refuses_nonuniform.
    // CEP:SECURITY: The whole-range precondition is the privilege-change guard; no partial coalesce can exist.
    pub fn coalesce_pages_at_depth(
        &mut self,
        va: u64,
        target_depth: usize,
    ) -> Result<(u64, MapFlags), VmmError> {
        if !self.levels.is_canonical(va) {
            return Err(self.levels.canonical_error());
        }
        let leaf_shift = match self.coarse_leaf_shift(target_depth) {
            Some(shift) => shift,
            None => return Err(VmmError::InvalidArgument),
        };
        let class_mask = (1u64 << leaf_shift) - 1;
        if (va & class_mask) != 0 {
            return Err(VmmError::Unaligned);
        }
        let table = self.walk_to_leaf_table(va, target_depth)?;
        let slot = slot_at(va, leaf_shift);
        let raw = self.arena.entry(table, slot);
        if raw == EMPTY_ENTRY {
            return Err(VmmError::NotMapped);
        }
        let (addr, flags) = decode(raw)?;
        if flags.large_page {
            // The slot already holds a leaf of the target class: the
            // range is one mapping, not 512, and the operation names a
            // granularity the space is already at.
            return Err(VmmError::GranularityMismatch);
        }
        if !flags.present {
            // The model never mints a non-present intermediate link.
            return Err(VmmError::InvalidEntry);
        }
        let child = self.arena.table_index_of(addr)?;
        let child_stride = 1u64 << self.levels.shift_at(target_depth + 1);
        let child_large = self.levels.leaf_capable(target_depth + 1);
        let (base_pa, mut leaf_flags) =
            self.inspect_uniform_range(child, child_stride, class_mask, child_large)?;
        leaf_flags.large_page = true;
        let leaf = encode(base_pa, leaf_flags)?;
        self.tlb.enqueue(va, TlbEventKind::Coalesce)?;
        self.arena.set_entry(table, slot, leaf);
        self.arena.release_table(child);
        Ok((base_pa, leaf_flags))
    }

    /// The shift of the coarse leaf class at a target depth, `None` when
    /// the depth does not name one of the two coarse leaf levels above
    /// the deepest table.
    // CEP:WHAT: Coarse-class shift resolution with the depth gate.
    // CEP:WHY: The class mask, the child stride, and the child PS placement of both shared engines derive from one resolution, so the 2 MiB and 1 GiB paths name their classes identically at both mode counts and a depth outside the two coarse classes is refused fail-closed.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None (the callers classify InvalidArgument) for a depth that is not a leaf-capable level above the deepest table.
    // CEP:ASSUMES: The mode's shift table names the leaf classes.
    // CEP:COST: O(1) table lookups.
    // CEP:EVIDENCE: cargo test -p civ-vmm split and coalesce matrices (MEM-c16, MEM-c17).
    // CEP:SECURITY: The depth gate keeps the public engines inside the two coarse classes.
    fn coarse_leaf_shift(&self, target_depth: usize) -> Option<u32> {
        if target_depth + 1 >= self.levels.index_count() || !self.levels.leaf_capable(target_depth)
        {
            return None;
        }
        Some(self.levels.shift_at(target_depth))
    }

    /// The class mask of a coarse leaf level counted from the deepest
    /// table (2 for the 2 MiB class, 3 for the 1 GiB class).
    // CEP:WHAT: Class-mask derivation from the depth-from-bottom constant.
    // CEP:WHY: The public 1 GiB pair validates its arguments with the same derivation the shared engines use, so the alignment gate cannot diverge between the wrappers and the engines.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total for the two named constants.
    // CEP:ASSUMES: The depth-from-bottom constants name the coarse classes.
    // CEP:COST: O(1) table lookup and shift.
    // CEP:EVIDENCE: cargo test -p civ-vmm 1 GiB leaf matrix (MEM-c15).
    // CEP:SECURITY: The alignment gate is shared, not duplicated.
    fn class_mask_at(&self, depth_from_bottom: usize) -> u64 {
        let depth = self.levels.index_count() - depth_from_bottom;
        (1u64 << self.levels.shift_at(depth)) - 1
    }

    /// Inspects one 512-entry child table for the exact coalesce
    /// precondition: fully occupied, uniform flags matching the child PS
    /// expectation, contiguous physical run at the frame stride, base
    /// aligned to the class.
    // CEP:ID: MEM-a78
    // CEP:WHAT: Whole-range uniformity, contiguity, and alignment inspection with the child-PS expectation, the checked expected-address arithmetic, and the class-aligned base gate, returning the run's base and flags.
    // CEP:WHY: The inspection is the exactness argument of promotion neutrality over the entries themselves (standards 66.1 two-source discipline): no summary state can drift from the table it summarizes, and the child-PS expectation keeps the 4 KiB and 2 MiB child classes classified by their own structural rules.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NotCoalescible for an empty slot, divergent flags, a non-contiguous run, a misaligned base, or an entry whose PS placement contradicts the child class in the finer direction; InvalidEntry for a PS bit at the page-table level (structurally impossible) and ReservedFlags forwarded from decode; never mutates.
    // CEP:ASSUMES: The child table is the one the engine resolved; the expected-address arithmetic is checked; transition entries participate exactly like present ones.
    // CEP:COST: O(ENTRIES_PER_TABLE) decodes and comparisons.
    // CEP:EVIDENCE: cargo test -p civ-vmm coalesce matrix (MEM-c17); Kani proof proof_coalesce_refuses_nonuniform.
    // CEP:SECURITY: Divergent flag sets refuse the promotion, so no privilege change can hide inside a fold.
    fn inspect_uniform_range(
        &self,
        child: u32,
        frame_stride: u64,
        class_mask: u64,
        child_large: bool,
    ) -> Result<(u64, MapFlags), VmmError> {
        let first_raw = self.arena.entry(child, 0);
        if first_raw == EMPTY_ENTRY {
            return Err(VmmError::NotCoalescible);
        }
        let (base_pa, base_flags) = decode(first_raw)?;
        if base_flags.large_page != child_large {
            if child_large {
                // A non-large entry at the page-directory level links a
                // finer structure: the range is not 512 leaves.
                return Err(VmmError::NotCoalescible);
            }
            // A PS bit at the page-table level is structurally
            // impossible.
            return Err(VmmError::InvalidEntry);
        }
        if (base_pa & class_mask) != 0 {
            // A run base off the class alignment cannot be translated by
            // one leaf of the class.
            return Err(VmmError::NotCoalescible);
        }
        for offset in 1..ENTRIES_PER_TABLE {
            let raw = self.arena.entry(child, offset as u16);
            if raw == EMPTY_ENTRY {
                return Err(VmmError::NotCoalescible);
            }
            let (pa, flags) = decode(raw)?;
            if flags.large_page != child_large {
                if child_large {
                    return Err(VmmError::NotCoalescible);
                }
                return Err(VmmError::InvalidEntry);
            }
            if flags != base_flags {
                return Err(VmmError::NotCoalescible);
            }
            let stride = match (offset as u64).checked_mul(frame_stride) {
                Some(product) => product,
                None => return Err(VmmError::NotCoalescible),
            };
            match base_pa.checked_add(stride) {
                Some(expected) if expected == pa => {}
                _ => return Err(VmmError::NotCoalescible),
            }
        }
        Ok((base_pa, base_flags))
    }
}

/// Encodes one 1 GiB leaf entry from a validated base and flag set with
/// the PS bit set for the PDPT level.
// CEP:WHAT: Local 1 GiB leaf mint over the shared codec.
// CEP:WHY: The public map_1g path names the same encoding the entry codec provides (ticket CEP-102); one wrapper keeps the import surface of this file minimal while the codec stays the single mint authority.
// CEP:STATUS: complete
// CEP:FAILURE: Forwards encode's InvalidAddress for a base outside the encodable window or off the 1 GiB alignment and InvalidFlags for a refused combination (including a caller-supplied large_page argument).
// CEP:ASSUMES: The base is untrusted (threat model TM-2) until the codec validates it.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-vmm 1 GiB leaf matrix (MEM-c15).
// CEP:SECURITY: The codec's window and alignment gates apply unchanged.
fn encode_1g(pa: u64, flags: MapFlags) -> Result<u64, VmmError> {
    crate::entry::encode_1g_leaf(pa, flags)
}
