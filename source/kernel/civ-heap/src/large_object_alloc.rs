// CEP:FILE: source/kernel/civ-heap/src/large_object_alloc.rs
// CEP:WHAT: The large-object allocation and free state machine (design.md 4.3 large-object allocator, ticket CEP-104): first-fit allocation over the free frame runs with exact-fit preference and split remainders recorded in unused registry entries, the three typed refusals for below-threshold requests, exhausted backing, and a full registry, and validated free with generation advance and predecessor/successor coalescing so adjacent free runs always merge.
// CEP:WHY: design.md 4.3 requires oversized requests to be served by whole-frame allocations with reuse and fragmentation accounting; first-fit with exact-fit preference keeps the scan loop-free over the registry slice, coalescing on free restores large runs that interleaved allocations fragment, and the generation-stamped region handle keeps the design.md 4.5 double-free and use-after-free obligations discharged at the frame granularity.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed error instead of panicking; failed operations leave the region registry bit-for-bit unchanged; the region array is mutated only after the request classification and both placement scans succeed.
// CEP:ASSUMES: The partition invariant inherited from construction: allocated and free runs are disjoint, every frame is covered by exactly one run, and no two free runs are adjacent (maintained by split-on-alloc and coalesce-on-free; the u32 run arithmetics are bounded by the total-frame ceiling, never wrapping). The per-entry generation invariant: an entry's generation advances by one on every free of that entry and is preserved through retirement and split-remainder recycling, so the live-epoch generations of each entry are strictly increasing (modulo 2^32) and no handle of a prior epoch validates against a later epoch. Requests are untrusted sizes (TM-2); handles are untrusted u64 values (TM-3).
// CEP:COST: alloc is O(registry capacity) (one fit scan plus one unused-entry scan) plus at most one run-length zero fill; free is O(registry capacity) (one predecessor and one successor scan) plus at most one run-length poison fill; no allocation, no arena metadata bytes.
// CEP:EVIDENCE: adversarial matrices in source/kernel/civ-heap/tests/large_object_tests.rs; Kani harnesses MEM-b34 (partition invariant and inverse) and MEM-b35 (handle fail-closed over the full u64 space).
// CEP:SECURITY: The large-object allocation boundary; request sizes and handles are untrusted, every mutation is validated first, and the arena's object bytes are never used to store allocator state (unlike the slab's intrusive link), so caller data corruption cannot forge the free structure.

//! Large-object allocation and free state machine.

use crate::classes::SizeClassTable;
use crate::error::HeapError;
use crate::large_object::{LargeHandle, LargeObjectRegistry, LargeRegion, LARGE_FRAME_SIZE};
use crate::slab::POISON_BYTE;

impl<'a> LargeObjectRegistry<'a> {
    /// Allocates a whole-frame run covering `request` bytes and returns
    /// its handle.
    ///
    /// Requests of zero bytes and requests that fit the size-class table
    /// are refused ([`HeapError::ZeroSizedRequest`],
    /// [`HeapError::RequestTooSmall`]; classable requests route to the
    /// per-class slabs). The run size is the ceiling of the request in
    /// frames, computed with checked arithmetic
    /// ([`HeapError::Overflow`] for domain-exceeding requests). Placement
    /// prefers an exact-fit free run (no registry entry consumed, no
    /// remainder); otherwise the first free run that fits is split and the
    /// remainder is recorded in an unused entry
    /// ([`HeapError::LargeRegistryFull`] when the registry has none). With
    /// zero-on-alloc enabled the run's bytes are cleared before the handle
    /// is returned. No fitting run at all is
    /// [`HeapError::LargeBackingExhausted`] (exhausted backing, the typed
    /// refusal the model offers instead of growth).
    // CEP:WHAT: Carves a frame run for an oversized request with exact-fit preference, split placement, and typed refusals for every misuse.
    // CEP:WHY: design.md 4.3 large-object allocation; the exact-fit preference is the reuse discipline (a freed run of the same shape is consumed without fragmenting the registry), and the three typed refusals keep the routing contract closed: classable requests never consume frames, impossible requests never wait, and a full registry never overwrites live entries.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns ZeroSizedRequest, RequestTooSmall, Overflow, LargeBackingExhausted, or LargeRegistryFull per the contract; every scan completes before any mutation, so every refusal leaves the registry bit-for-bit unchanged.
    // CEP:ASSUMES: The request is an untrusted byte count; the registry maintains the partition invariant, which bounds the split arithmetic (first + needed <= total frames fits u32).
    // CEP:COST: O(registry capacity) scans plus at most one run-length zero fill; allocation-free.
    // CEP:EVIDENCE: unit tests test_large_routing_refusals and test_large_alloc_free_lifecycle; Kani harness MEM-b34.
    // CEP:SECURITY: The zero-on-alloc mode is the disclosure control (design.md 1.3): with it enabled the caller never observes prior run contents; with it disabled the run's prior contents surface, the documented residual of the off mode.
    // CEP:ID: MEM-a101
    pub fn alloc(&mut self, request: usize) -> Result<LargeHandle, HeapError> {
        if request == 0 {
            return Err(HeapError::ZeroSizedRequest);
        }
        if request <= SizeClassTable::MAX_CLASS_SIZE {
            return Err(HeapError::RequestTooSmall);
        }
        let widened = match (request as u64).checked_add(LARGE_FRAME_SIZE as u64 - 1) {
            Some(widened) => widened,
            None => return Err(HeapError::Overflow),
        };
        let needed = match u32::try_from(widened / LARGE_FRAME_SIZE as u64) {
            Ok(needed) => needed,
            Err(_) => return Err(HeapError::Overflow),
        };
        let total_frames = (self.arena.len() / LARGE_FRAME_SIZE) as u32;
        if needed > total_frames {
            return Err(HeapError::LargeBackingExhausted);
        }
        let (target, exact) = match self.find_fit(needed) {
            Some(found) => found,
            None => return Err(HeapError::LargeBackingExhausted),
        };
        let mut split = None;
        if !exact {
            split = match self.find_unused() {
                Some(entry) => Some(entry),
                None => return Err(HeapError::LargeRegistryFull),
            };
        }
        let region = self.regions[target];
        if let Some(entry) = split {
            // The remainder inherits the recycled entry's generation, not
            // zero: an entry's epoch counter must never reset, or a handle
            // from an earlier epoch of that entry would validate against a
            // later one (the per-entry no-reuse invariant behind the ABA
            // argument; ticket CEP-156).
            let entry_generation = self.regions[entry].generation;
            self.regions[entry] = LargeRegion::free_with_generation(
                region.first_frame + needed,
                region.frame_count - needed,
                entry_generation,
            );
            self.regions[target].frame_count = needed;
        }
        self.regions[target].allocated = true;
        let first_frame = self.regions[target].first_frame;
        let generation = self.regions[target].generation;
        if self.zero_on_alloc {
            self.fill_region(first_frame, needed, 0)?;
        }
        Ok(LargeHandle::pack(target as u32, generation))
    }

    /// Frees the run named by a handle after full validation, advances
    /// its generation, and coalesces every adjacent free run.
    ///
    /// Validation order (all before any mutation): index range
    /// ([`HeapError::InvalidSlot`]), occupancy ([`HeapError::SlotNotLive`]
    /// for double frees and never-allocated regions), generation
    /// ([`HeapError::StaleHandle`]). On success the run becomes free, its
    /// generation advances so no handle for the freed epoch can validate,
    /// a free run ending exactly at its first frame and a free run starting
    /// exactly at its end frame are merged into it (or it into the
    /// predecessor), the absorbed entries retire to unused, and with
    /// poison-on-free enabled the run's bytes are filled with
    /// [`crate::POISON_BYTE`] before the merge.
    // CEP:WHAT: Validates a handle, returns its run to the free structure with a generation advance, and coalesces adjacent free runs.
    // CEP:WHY: design.md 4.5 no-double-free and no-use-after-free at the frame granularity plus design.md 4.3 reuse: coalescing on free is what keeps freed runs mergeable into large runs again, so external fragmentation decays as allocations drain instead of accumulating.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidSlot, SlotNotLive, or StaleHandle per the validation order; the registry is bit-for-bit unchanged on every error path.
    // CEP:ASSUMES: The handle is an untrusted u64. The partition invariant guarantees the predecessor and successor scans each find at most one entry, so the merge arithmetic (counts summed within the total-frame ceiling) cannot wrap.
    // CEP:COST: O(registry capacity) neighbor scans plus at most one run-length poison fill; allocation-free.
    // CEP:EVIDENCE: unit tests test_large_fragmentation_and_coalescing and test_large_handle_fail_closed; Kani harnesses MEM-b34 and MEM-b35.
    // CEP:SECURITY: Free is the large-object reclamation boundary; the generation advance guarantees no handle for the freed epoch validates again (the 2^32 wrap residual is the documented TM-3 mirror).
    // CEP:ID: MEM-a102
    pub fn free(&mut self, handle: LargeHandle) -> Result<(), HeapError> {
        let index = self.validate_live(handle)?;
        let first_frame = self.regions[index as usize].first_frame;
        let frame_count = self.regions[index as usize].frame_count;
        if self.poison_on_free {
            self.fill_region(first_frame, frame_count, POISON_BYTE)?;
        }
        let end_frame = (first_frame as u64) + (frame_count as u64);
        let generation = self.regions[index as usize].generation;
        self.regions[index as usize] = LargeRegion {
            first_frame,
            frame_count,
            generation: generation.wrapping_add(1),
            allocated: false,
        };
        let predecessor = self.find_predecessor(first_frame);
        let successor = self.find_successor(end_frame);
        if let Some(pred) = predecessor {
            self.regions[pred].frame_count += frame_count;
            if let Some(succ) = successor {
                self.regions[pred].frame_count += self.regions[succ].frame_count;
                self.retire(succ);
            }
            self.retire(index as usize);
        } else if let Some(succ) = successor {
            let succ_count = self.regions[succ].frame_count;
            self.retire(succ);
            self.regions[index as usize].frame_count += succ_count;
        }
        Ok(())
    }

    /// Finds a free run for a needed count: an exact fit if one exists,
    /// otherwise the first free run that fits.
    // CEP:WHAT: Scans the registry for an exact-fit free run or the first sufficient free run.
    // CEP:WHY: Exact-fit preference is the reuse discipline that avoids consuming an unused entry and fragmenting a larger run when a same-shape run is free; first-fit is the deterministic placement policy that keeps the scan order stable for tests and proofs.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None when no free run fits, which the caller classifies as the exhausted-backing refusal.
    // CEP:ASSUMES: The registry maintains the three-state partition.
    // CEP:COST: O(registry capacity); one pass with two comparisons per free entry.
    // CEP:EVIDENCE: unit test test_large_alloc_free_lifecycle; Kani harness MEM-b34.
    fn find_fit(&self, needed: u32) -> Option<(usize, bool)> {
        let mut index = 0;
        let mut first_fit: Option<usize> = None;
        while index < self.regions.len() {
            let region = self.regions[index];
            if region.is_free() {
                if region.frame_count == needed {
                    return Some((index, true));
                }
                if region.frame_count > needed && first_fit.is_none() {
                    first_fit = Some(index);
                }
            }
            index += 1;
        }
        first_fit.map(|index| (index, false))
    }

    /// Finds the first unused registry entry for a split remainder.
    // CEP:WHAT: Scans the registry for an entry recording no run.
    // CEP:WHY: The split path needs a destination for the remainder; scanning keeps the free structure entirely in the region array with no auxiliary list to drift.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None when the registry is full, which the caller classifies as the registry-full refusal.
    // CEP:ASSUMES: The registry maintains the three-state partition.
    // CEP:COST: O(registry capacity); one pass with one classification per entry.
    // CEP:EVIDENCE: unit test test_large_alloc_free_lifecycle (registry-full refusal).
    fn find_unused(&self) -> Option<usize> {
        let mut index = 0;
        while index < self.regions.len() {
            if self.regions[index].is_unused() {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    /// Finds the free run ending exactly at `first_frame`.
    // CEP:WHAT: Scans for the free run whose last frame precedes the named first frame.
    // CEP:WHY: Coalescing merges the freed run with its frame-space predecessor; the partition invariant guarantees at most one such run exists.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None when no free run is adjacent below.
    // CEP:ASSUMES: The partition invariant bounds first + count so the widened sum classifies adjacency exactly.
    // CEP:COST: O(registry capacity); one widened comparison per free entry.
    // CEP:EVIDENCE: unit test test_large_fragmentation_and_coalescing; Kani harness MEM-b34.
    fn find_predecessor(&self, first_frame: u32) -> Option<usize> {
        let mut index = 0;
        while index < self.regions.len() {
            let region = self.regions[index];
            if region.is_free()
                && (region.first_frame as u64) + (region.frame_count as u64) == first_frame as u64
            {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    /// Finds the free run starting exactly at `end_frame`.
    // CEP:WHAT: Scans for the free run whose first frame follows the named end frame.
    // CEP:WHY: Coalescing merges the freed run with its frame-space successor; the partition invariant guarantees at most one such run exists.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None when no free run is adjacent above.
    // CEP:ASSUMES: The end frame is a widened u64 sum computed by the free path.
    // CEP:COST: O(registry capacity); one widened comparison per free entry.
    // CEP:EVIDENCE: unit test test_large_fragmentation_and_coalescing; Kani harness MEM-b34.
    fn find_successor(&self, end_frame: u64) -> Option<usize> {
        let mut index = 0;
        while index < self.regions.len() {
            let region = self.regions[index];
            if region.is_free() && (region.first_frame as u64) == end_frame {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    /// Retires an entry to the unused state, PRESERVING its generation.
    // CEP:WHAT: Clears an entry's run (zero first frame and count, unallocated) while carrying the generation forward.
    // CEP:WHY: Absorbed entries must record no run or the partition invariant double-counts their frames, and the generation must survive the retirement because the entry will be recycled (as a split remainder or a future allocation target) — a reset counter would let a handle from an earlier epoch of the entry validate against a later epoch (the ABA defect of ticket CEP-156, fixed here); one retire sequence keeps the transition defined once.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the registry's own indices (callers pass validated indices).
    // CEP:ASSUMES: The caller passes an in-range index of an entry being absorbed; enforced by the free path's scan results.
    // CEP:COST: O(1); one entry write.
    // CEP:EVIDENCE: adversarial matrix test_large_epoch_monotonicity (MEM-c38); Kani harness MEM-b34.
    fn retire(&mut self, index: usize) {
        let generation = self.regions[index].generation;
        self.regions[index] = LargeRegion {
            first_frame: 0,
            frame_count: 0,
            generation,
            allocated: false,
        };
    }
}
