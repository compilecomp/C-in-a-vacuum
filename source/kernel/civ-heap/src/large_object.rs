// CEP:FILE: source/kernel/civ-heap/src/large_object.rs
// CEP:WHAT: The frame-backed large-object registry types (design.md 4.3 large-object allocator, ticket CEP-104): LargeHandle, the opaque u64 token packing a region index and generation; LargeRegion, one registry entry naming a contiguous frame run as allocated, free, or unused; and the LargeObjectRegistry constructor over a caller-provided frame-multiple arena plus a caller-provided region registry slice, with the validated handle resolution and region byte access (the allocation and free state machine lives in large_object_alloc.rs, the statistics in large_object_stats.rs).
// CEP:WHY: design.md 4.3 requires requests above SizeClassTable::MAX_CLASS_SIZE to route to a frame-backed large-object allocator instead of failing; carving whole frames from the same caller-provided backing model (one arena slice, one metadata slice, no allocation, no dependencies) keeps the crate host-testable and proof-friendly while the generation-stamped region handle keeps the double-free and use-after-free obligations of design.md 4.5 discharged at this boundary exactly as the slab discharges them.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Construction returns typed errors (InvalidArgument for a zero-length arena or registry, BackingMismatch for an arena whose length is not an exact frame multiple, Overflow for geometries whose frame or index counts exceed the u32 encodings) and performs no writes before validation passes; handle resolution returns the three-stage taxonomy (InvalidSlot, SlotNotLive, StaleHandle); no panic on any input.
// CEP:ASSUMES: The caller owns the arena and the region registry slice exclusively for the registry's lifetime; enforced by the mutable borrows. The arena is caller-provided memory (the crate's backing-store provider model): the model never allocates, so "exhausted backing" is the typed refusal for an arena with no fitting free frame run, not a growth path. Generation counters are u32, advance by exactly one on every region free, and are PRESERVED through retirement and split-remainder recycling (an entry's live-epoch generations are strictly increasing modulo 2^32), so no handle of a prior epoch of an entry can validate against a later epoch of the same entry; the 2^32 wrap residual mirrors security/threat_model.md TM-3.
// CEP:COST: construction is O(registry capacity) initialization writes; handle resolution and byte-bounds computation are O(1); region fills are O(region bytes); all operations allocation-free.
// CEP:EVIDENCE: adversarial matrices in source/kernel/civ-heap/tests/large_object_tests.rs; Kani harnesses MEM-b34 and MEM-b35 in src/proofs_large.rs; registry entries MEM-a100..MEM-a106.
// CEP:SECURITY: Large handles are untrusted u64 values (threat model TM-3); free and region_mut validate index range, region state, and generation before any byte is touched, so double free, use-after-free, and forged handles fail closed with typed errors and no state mutation.

//! Frame-backed large-object registry: handle and region types.

use crate::error::HeapError;

/// Frame granularity of the large-object backing, in bytes.
///
/// One frame is the indivisible unit of large-object carving: every
/// allocation occupies a whole number of frames, and the arena length
/// must be an exact multiple of this constant (no slack bytes). The
/// value is the model's frame size (a 4 KiB frame, the design.md 4.3
/// frame-allocator unit); the model never touches real page tables.
pub const LARGE_FRAME_SIZE: usize = 4096;

/// Bit position of the generation inside a large handle's encoding.
const LARGE_HANDLE_SHIFT: u32 = 32;

/// An opaque large-object handle: region index in the low 32 bits,
/// generation in the high 32 bits.
///
/// Holders treat this as an opaque u64; any value can be presented to
/// [`crate::LargeObjectRegistry::free`] and
/// [`crate::LargeObjectRegistry::region_mut`], which fail closed unless
/// the region index is in range, the region is allocated, and the
/// generation matches (threat model TM-3). The generation advances each
/// time a region is freed, so a handle from a previous epoch of the same
/// region is refused (ABA prevention; the 2^32 wrap residual is
/// documented in the crate invariants).
// CEP:WHAT: The opaque large-object token packing a region index and a generation into one u64.
// CEP:WHY: A register-sized opaque token keeps the large-object reference cheap while the generation component makes stale references fail closed at validation time, mirroring SlotHandle at the frame granularity.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The encoding is validated only at resolution time; the type itself accepts any packed value by design (TM-3 adversary model).
// CEP:COST: O(1) pack/unpack; Copy type with no drop glue.
// CEP:EVIDENCE: adversarial matrix in source/kernel/civ-heap/tests/large_object_tests.rs; Kani harness MEM-b35 over the full u64 space.
// CEP:SECURITY: The token carries large-object lifetime authority; it leaks no registry internals beyond what a successful validation returns.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct LargeHandle(u64);

impl LargeHandle {
    /// Packs a region index and generation into a handle.
    // CEP:WHAT: Packs a region index and generation into the opaque handle encoding.
    // CEP:WHY: One u64 handle keeps the region reference register-sized; packing is the only place the encoding is defined, so forging requires the full u64 (threat model TM-3).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function over index and generation pairs.
    // CEP:ASSUMES: The region index fits u32; enforced by the registry construction ceiling.
    // CEP:COST: O(1); one shift and one OR.
    // CEP:EVIDENCE: unit test test_large_handle_fail_closed (encoding round trip on live and forged values).
    // CEP:ID: MEM-a104
    #[inline]
    pub const fn pack(region_index: u32, generation: u32) -> Self {
        Self(((generation as u64) << LARGE_HANDLE_SHIFT) | region_index as u64)
    }

    /// Region index component of the handle.
    // CEP:WHAT: Extracts the region index from the handle encoding.
    // CEP:WHY: Validation's bounds check needs the index; extraction here keeps the encoding defined in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one narrowing move.
    // CEP:EVIDENCE: unit test test_large_handle_fail_closed.
    #[inline]
    pub const fn region_index(self) -> u32 {
        self.0 as u32
    }

    /// Generation component of the handle.
    // CEP:WHAT: Extracts the generation from the handle encoding.
    // CEP:WHY: Validation's staleness check compares this against the region's live generation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one shift.
    // CEP:EVIDENCE: unit test test_large_handle_fail_closed.
    #[inline]
    pub const fn generation(self) -> u32 {
        (self.0 >> LARGE_HANDLE_SHIFT) as u32
    }

    /// The raw handle value.
    // CEP:WHAT: Returns the raw u64 handle value.
    // CEP:WHY: Handles cross subsystem boundaries as raw values; explicit conversion marks that boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_large_handle_fail_closed.
    #[inline]
    pub const fn as_raw(self) -> u64 {
        self.0
    }

    /// Rebuilds a handle from a raw u64; every u64 is a legal encoding.
    // CEP:WHAT: Rebuilds a handle from a raw, untrusted u64 value.
    // CEP:WHY: Handles cross subsystem boundaries as raw values; one explicit unpacking constructor keeps the encoding defined in one place while free and region_mut validate every component.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function by design.
    // CEP:ASSUMES: The raw value is untrusted; no assumption is made about its provenance; validation happens at resolution.
    // CEP:COST: O(1); single register move.
    // CEP:EVIDENCE: unit test test_large_handle_fail_closed; Kani harness MEM-b35 (full u64 handle space).
    // CEP:ID: MEM-a105
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
}

/// One large-object registry entry: a contiguous run of frames.
///
/// An entry is in exactly one of three states: allocated (the run backs
/// a live large object), free (the run is available and is part of the
/// free structure), or unused (`frame_count == 0`, recording no run; the
/// reservoir of entries the split path consumes). The free structure is
/// the set of free entries themselves; the design.md 4.3 per-node
/// backing-slab pattern is realized as one caller-provided registry
/// slice instead of linked nodes, so no bytes of the arena are spent on
/// allocator metadata.
// CEP:WHAT: One registry entry naming a contiguous frame run with generation and occupancy.
// CEP:WHY: design.md 4.3 allocation metadata for the large-object path; first-frame plus frame-count plus generation is exactly the state needed to refuse double frees and stale handles while private fields prevent forgery of any component.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: State transitions are enforced exclusively by LargeObjectRegistry; enforced by private fields. Unused entries carry frame_count zero and first_frame zero by convention.
// CEP:COST: O(1) per field access; Copy type with no drop glue.
// CEP:EVIDENCE: adversarial matrices in source/kernel/civ-heap/tests/large_object_tests.rs; Kani harnesses MEM-b34 and MEM-b35.
// CEP:SECURITY: Region metadata is the stored lifetime state; private fields prevent occupancy, geometry, or generation forgery outside the registry.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct LargeRegion {
    pub(crate) first_frame: u32,
    pub(crate) frame_count: u32,
    pub(crate) generation: u32,
    pub(crate) allocated: bool,
}

impl LargeRegion {
    /// The unused registry entry value.
    // CEP:WHAT: Constructs the unused registry entry value.
    // CEP:WHY: Caller-provided registry memory must never surface as free frame runs; a single named empty value makes the initialization contract mechanical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Unused entries record no run; the split path is their only consumer.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: unit test test_large_construction_matrix.
    #[inline]
    pub const fn unused() -> Self {
        Self {
            first_frame: 0,
            frame_count: 0,
            generation: 0,
            allocated: false,
        }
    }

    /// The free registry entry for a run starting at `first_frame`.
    ///
    /// Construction-only form: the generation is zero because a fresh
    /// registry has no prior epochs. The split path must use
    /// [`LargeRegion::free_with_generation`] so a recycled entry's epoch
    /// counter never resets (the per-entry no-reuse invariant).
    // CEP:WHAT: Constructs the free-run registry entry value with a zero generation.
    // CEP:WHY: Construction and the split path record available runs in one place; this zero-generation form is valid only where no prior epoch exists (construction over caller memory the registry fully overwrites), and the split path's preservation requirement is what keeps the per-entry generation sequence monotone.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The caller passes an in-arena first frame and a nonzero count; enforced by the registry. No prior epoch of this entry exists (construction only).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_large_construction_matrix.
    #[inline]
    pub(crate) const fn free(first_frame: u32, frame_count: u32) -> Self {
        Self {
            first_frame,
            frame_count,
            generation: 0,
            allocated: false,
        }
    }

    /// The free-run registry entry carrying a preserved generation.
    // CEP:WHAT: Constructs the free-run registry entry value with an explicit generation.
    // CEP:WHY: The per-entry no-reuse invariant (the ABA-freedom argument behind the handle encoding) requires that a recycled entry — a retired entry reused as a split remainder — carries its generation history forward, never zero; the split path constructs remainders through this form with the unused entry's current generation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The generation is the entry's current epoch counter (the caller preserves it).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: adversarial matrix test_large_epoch_monotonicity (MEM-c38); Kani harness MEM-b34.
    #[inline]
    pub(crate) const fn free_with_generation(
        first_frame: u32,
        frame_count: u32,
        generation: u32,
    ) -> Self {
        Self {
            first_frame,
            frame_count,
            generation,
            allocated: false,
        }
    }

    /// First frame of the run.
    // CEP:WHAT: Returns the run's first frame index.
    // CEP:WHY: Statistics and byte-bounds computations need the run origin; the accessor is read-only so external observers cannot move a run.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value is maintained by the registry.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_large_fragmentation_and_coalescing.
    #[inline]
    pub const fn first_frame(&self) -> u32 {
        self.first_frame
    }

    /// Frame count of the run.
    // CEP:WHAT: Returns the run's frame count.
    // CEP:WHY: Statistics and byte-bounds computations need the run length; the accessor is read-only.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value is maintained by the registry.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_large_fragmentation_and_coalescing.
    #[inline]
    pub const fn frame_count(&self) -> u32 {
        self.frame_count
    }

    /// Generation of the region's current epoch.
    // CEP:WHAT: Returns the region's generation counter.
    // CEP:WHY: The free path advances the generation exactly when a region stops being live; external witnesses need the value to pin stale-handle classification.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value is maintained by the registry.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_large_handle_fail_closed.
    #[inline]
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    /// Occupancy of the region.
    // CEP:WHAT: Returns whether the region currently backs a live large object.
    // CEP:WHY: The independent accounting witness and external tests need occupancy without trusting derived statistics.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value is maintained by the registry.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_large_alloc_free_lifecycle.
    #[inline]
    pub const fn is_allocated(&self) -> bool {
        self.allocated
    }

    /// Whether the entry records a free run (unallocated, nonzero count).
    // CEP:WHAT: Classifies the entry as a free run.
    // CEP:WHY: The alloc scan, the neighbor scans, and the statistics all partition entries into free runs versus the rest; one classifier keeps the partition definition in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The registry maintains the three-state discipline.
    // CEP:COST: O(1); two comparisons.
    // CEP:EVIDENCE: Kani harnesses MEM-b34 and MEM-b35.
    #[inline]
    pub(crate) const fn is_free(&self) -> bool {
        !self.allocated && self.frame_count > 0
    }

    /// Whether the entry records no run at all.
    // CEP:WHAT: Classifies the entry as unused.
    // CEP:WHY: The split path consumes unused entries; the classifier keeps the three-state partition total.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The registry maintains the three-state discipline.
    // CEP:COST: O(1); two comparisons.
    // CEP:EVIDENCE: unit test test_large_alloc_free_lifecycle.
    #[inline]
    pub(crate) const fn is_unused(&self) -> bool {
        !self.allocated && self.frame_count == 0
    }
}

/// A fixed-capacity registry of frame-backed large objects over a
/// caller-provided arena and region slice.
// CEP:WHAT: The large-object registry state over caller-provided frame-multiple arena bytes and a region metadata slice.
// CEP:WHY: Centralizing large-object allocation, validation, and reclamation in one checked state machine makes the design.md 4.3 large-object boundary single-gated and provable, exactly as the slab does for class-sized objects.
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed error instead of panicking; failed operations leave registry control state unchanged; allocation state (region array) is mutated only after every validation passes.
// CEP:ASSUMES: Single-owner access; the arena length is an exact frame multiple and the region slice length is nonzero, validated at construction and invariant thereafter. Region index and frame counts fit u32 by the construction ceilings.
// CEP:COST: see large_object_alloc.rs and large_object_stats.rs per-operation costs; all operations allocation-free.
// CEP:EVIDENCE: adversarial matrices in source/kernel/civ-heap/tests/large_object_tests.rs; Kani harnesses MEM-b34 and MEM-b35.
// CEP:SECURITY: The large-object reclamation boundary (design.md 4.3, 4.5); handles are untrusted and every mutation is validated first.
#[derive(Debug)]
pub struct LargeObjectRegistry<'a> {
    pub(crate) arena: &'a mut [u8],
    pub(crate) regions: &'a mut [LargeRegion],
    pub(crate) zero_on_alloc: bool,
    pub(crate) poison_on_free: bool,
}

impl<'a> LargeObjectRegistry<'a> {
    /// Validates the arena and registry slices, then initializes the
    /// free structure: one free run covering the whole arena in entry
    /// zero, every other entry unused.
    ///
    /// Rejections (all before any write): a zero-length registry or
    /// zero-length arena ([`HeapError::InvalidArgument`]); an arena
    /// whose length is not an exact multiple of
    /// [`LARGE_FRAME_SIZE`] ([`HeapError::BackingMismatch`]); a frame
    /// count or registry length that exceeds the u32 handle-encoding
    /// domain ([`HeapError::Overflow`], unreachable on 64-bit hosts for
    /// realistic geometries and retained defense for narrower hosts).
    // CEP:WHAT: Constructs the large-object registry over caller-provided arena bytes and region metadata, validating every length exactly and building the initial single free run.
    // CEP:WHY: All structural validation happens once here so later operations rely on a proven-valid state; the exact frame-multiple rule (not "at least") prevents silent slack bytes from aliasing into frame arithmetic later.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the typed errors listed in the contract; validation performs no writes; no panic on any input, including overflow-shaped lengths (frame and index counts are computed through u64 and u32 conversions, so absurd geometries classify as Overflow or BackingMismatch).
    // CEP:ASSUMES: The caller owns both slices exclusively; enforced by the mutable borrows. The region registry capacity is the caller's fragmentation-vs-bookkeeping trade: more entries means more split remainders can be recorded before LargeRegistryFull.
    // CEP:COST: O(1) validation plus one O(registry capacity) initialization pass; one region write per entry; no arena byte is touched.
    // CEP:EVIDENCE: unit test test_large_construction_matrix; Kani harness MEM-b34.
    // CEP:SECURITY: Arena and registry contents are untrusted (threat model TM-1/TM-2); every registry entry is overwritten at construction, so caller memory never surfaces as free frame runs.
    // CEP:ID: MEM-a100
    pub fn new(
        arena: &'a mut [u8],
        regions: &'a mut [LargeRegion],
        zero_on_alloc: bool,
        poison_on_free: bool,
    ) -> Result<Self, HeapError> {
        if regions.is_empty() {
            return Err(HeapError::InvalidArgument);
        }
        if arena.is_empty() {
            return Err(HeapError::InvalidArgument);
        }
        if !arena.len().is_multiple_of(LARGE_FRAME_SIZE) {
            return Err(HeapError::BackingMismatch);
        }
        let total_frames = match u32::try_from(arena.len() / LARGE_FRAME_SIZE) {
            Ok(total_frames) => total_frames,
            Err(_) => return Err(HeapError::Overflow),
        };
        if regions.len() > u32::MAX as usize {
            return Err(HeapError::Overflow);
        }
        regions[0] = LargeRegion::free(0, total_frames);
        let mut index = 1;
        while index < regions.len() {
            regions[index] = LargeRegion::unused();
            index += 1;
        }
        Ok(LargeObjectRegistry {
            arena,
            regions,
            zero_on_alloc,
            poison_on_free,
        })
    }

    /// Validates a handle and returns the region's byte range for
    /// exclusive access.
    ///
    /// Validation is identical to free: index range, occupancy,
    /// generation. The returned borrow is tied to this `&mut self`
    /// call, so no other registry operation can run while the caller
    /// holds the region.
    // CEP:WHAT: Resolves a validated live handle to its region's exclusive byte range.
    // CEP:WHY: design.md 4.3 lifetime validation for the large-object path; every access revalidates the full region state, so a stale or forged handle can never reach arena bytes.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidSlot, SlotNotLive, or StaleHandle exactly as free; no state mutation occurs on any path.
    // CEP:ASSUMES: The handle is an untrusted u64.
    // CEP:COST: O(1); three checks plus checked bounds arithmetic and one slice split.
    // CEP:EVIDENCE: unit test test_large_handle_fail_closed; Kani harness MEM-b35.
    // CEP:SECURITY: Use-after-free discharge for the large-object access path (design.md 4.5): the generation check refuses handles from any previous epoch of the region.
    // CEP:ID: MEM-a103
    pub fn region_mut(&mut self, handle: LargeHandle) -> Result<&mut [u8], HeapError> {
        let index = self.validate_live(handle)?;
        let region = self.regions[index as usize];
        let (start, end) = self.region_bounds(region.first_frame, region.frame_count)?;
        match self.arena.get_mut(start..end) {
            Some(bytes) => Ok(bytes),
            None => Err(HeapError::InvalidSlot),
        }
    }

    /// Complete read-only state witness: the region registry slice.
    // CEP:WHAT: Returns the complete registry control state as a read-only region slice.
    // CEP:WHY: Transactionality checks compare registry state before and after a refused operation; integration tests sit outside the crate boundary and cannot read the crate-private fields, so one total read-only witness keeps the property checkable without exposing any mutation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The witness is read-only; callers can compare but not mutate.
    // CEP:COST: O(1); one slice reference.
    // CEP:EVIDENCE: unit test test_large_handle_fail_closed (state-unchanged assertions).
    #[inline]
    pub fn state(&self) -> &[LargeRegion] {
        self.regions
    }

    /// Runs the three-stage handle validation and returns the region index.
    // CEP:WHAT: Validates a large handle against the registry: range, occupancy, generation.
    // CEP:WHY: free and region_mut share one validation sequence so the fail-closed order (bounds, occupancy, generation) cannot drift between call sites, mirroring the slab's shared validator.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidSlot, SlotNotLive, or StaleHandle per the documented order; no mutation.
    // CEP:ASSUMES: The handle is an untrusted u64.
    // CEP:COST: O(1); three checks.
    // CEP:EVIDENCE: unit test test_large_handle_fail_closed; Kani harness MEM-b35.
    pub(crate) fn validate_live(&self, handle: LargeHandle) -> Result<u32, HeapError> {
        let index = handle.region_index();
        if index as usize >= self.regions.len() {
            return Err(HeapError::InvalidSlot);
        }
        let region = self.regions[index as usize];
        if !region.allocated {
            return Err(HeapError::SlotNotLive);
        }
        if region.generation != handle.generation() {
            return Err(HeapError::StaleHandle);
        }
        Ok(index)
    }

    /// Computes a run's byte bounds in the arena with checked arithmetic.
    // CEP:WHAT: Computes the (start, end) byte range of a frame run with checked u64 widening.
    // CEP:WHY: Every arena byte access funnels through one checked bounds computation; absurd geometries classify as typed errors instead of wrapping (standards 66.2).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns Overflow when the widened product or sum leaves the u64 or usize domain and InvalidSlot when the range crosses the arena; both arms are unreachable within the validated construction invariant and are retained defense (standards 23.7).
    // CEP:ASSUMES: first_frame and frame_count were validated by construction or the registry's own state machine; the partition invariant bounds the product.
    // CEP:COST: O(1); two multiplications, one addition, two domain conversions, one comparison.
    // CEP:EVIDENCE: unit test test_large_construction_matrix; Kani harness MEM-b34.
    // CEP:ID: MEM-a117
    pub(crate) fn region_bounds(
        &self,
        first_frame: u32,
        frame_count: u32,
    ) -> Result<(usize, usize), HeapError> {
        let start = match (first_frame as u64).checked_mul(LARGE_FRAME_SIZE as u64) {
            Some(start) => start,
            None => return Err(HeapError::Overflow),
        };
        let length = match (frame_count as u64).checked_mul(LARGE_FRAME_SIZE as u64) {
            Some(length) => length,
            None => return Err(HeapError::Overflow),
        };
        let end = match start.checked_add(length) {
            Some(end) => end,
            None => return Err(HeapError::Overflow),
        };
        let start_index = match usize::try_from(start) {
            Ok(start_index) => start_index,
            Err(_) => return Err(HeapError::Overflow),
        };
        let end_index = match usize::try_from(end) {
            Ok(end_index) => end_index,
            Err(_) => return Err(HeapError::Overflow),
        };
        if end_index > self.arena.len() {
            return Err(HeapError::InvalidSlot);
        }
        Ok((start_index, end_index))
    }

    /// Fills one run's bytes with a pattern (zero-on-alloc or poison).
    // CEP:WHAT: Fills a frame run's arena bytes with one byte value through the checked bounds computation.
    // CEP:WHY: The security modes of design.md 1.3 apply to large objects exactly as to slab slots; the explicit index loop keeps the write bound visible to tests and the Kani write-bounds discipline.
    // CEP:STATUS: complete
    // CEP:FAILURE: Propagates the unreachable region_bounds typed errors (retained defense); every reachable path succeeds.
    // CEP:ASSUMES: The run is validated live or being released; enforced by the call sites.
    // CEP:COST: O(run bytes); one store per byte.
    // CEP:EVIDENCE: unit test test_large_handle_fail_closed (zero and poison mode semantics).
    pub(crate) fn fill_region(
        &mut self,
        first_frame: u32,
        frame_count: u32,
        byte: u8,
    ) -> Result<(), HeapError> {
        let (start, end) = self.region_bounds(first_frame, frame_count)?;
        let mut offset = start;
        while offset < end {
            self.arena[offset] = byte;
            offset += 1;
        }
        Ok(())
    }
}
