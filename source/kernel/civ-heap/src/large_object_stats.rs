// CEP:FILE: source/kernel/civ-heap/src/large_object_stats.rs
// CEP:WHAT: Large-object registry statistics (design.md 4.3 memory statistics and fragmentation accounting, ticket CEP-104): total, live, and free frame counts, live and free region counts, the largest free run, and the external-fragmentation metric (free frames minus the largest free run), every value derived by scanning the region registry with checked arithmetic instead of trusting mutable counters.
// CEP:WHY: design.md 4.3 requires allocation statistics and the CEP-104 scope requires fragmentation accounting; deriving every statistic from the region array itself makes the registry array the single source of truth, so counter drift is structurally impossible and a disagreement between a statistic and the array is detectable corruption (standards 66.1), at the cost of O(registry capacity) statistics.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Summations use checked arithmetic and return HeapError::Overflow if the sum leaves the u64 domain (unreachable within the u32-bounded partition invariant and retained defense); no panic on any input.
// CEP:ASSUMES: The registry maintains the partition invariant (allocated and free runs disjoint, every frame covered exactly once, counts bounded by the total-frame ceiling), which bounds every summation; the Kani harness MEM-b34 pins the invariant.
// CEP:COST: every accessor is O(registry capacity) with constant work per entry; no allocation.
// CEP:EVIDENCE: adversarial matrices in source/kernel/civ-heap/tests/large_object_tests.rs; Kani harness MEM-b34 (accounting equalities after every bounded operation).
// CEP:SECURITY: Statistics are read-only observations of untrusted-but-registry-maintained state; they leak no arena contents (design.md CIV-REQ-009).

//! Large-object registry statistics, derived from the region array.

use crate::error::HeapError;
use crate::large_object::LargeObjectRegistry;

impl<'a> LargeObjectRegistry<'a> {
    /// Total frames in the arena (arena bytes divided by the frame size).
    // CEP:WHAT: Returns the total frame count of the backing.
    // CEP:WHY: Exhaustion and fragmentation ratios need the denominator; deriving it from the validated arena length keeps one source of truth.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over the construction-validated geometry.
    // CEP:ASSUMES: The arena length is an exact frame multiple; enforced at construction.
    // CEP:COST: O(1); one division.
    // CEP:EVIDENCE: unit test test_large_construction_matrix.
    #[inline]
    pub const fn total_frames(&self) -> u64 {
        (self.arena.len() / crate::large_object::LARGE_FRAME_SIZE) as u64
    }

    /// Frames currently backing live large objects.
    // CEP:WHAT: Sums the frame counts of the allocated regions with checked arithmetic.
    // CEP:WHY: design.md 4.3 memory statistics for the large-object path; the scan is the independent-of-any-counter source of truth.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns Overflow only if the checked sum leaves the u64 domain (unreachable within the partition invariant; retained defense).
    // CEP:ASSUMES: The partition invariant bounds the sum by the total frame count.
    // CEP:COST: O(registry capacity); one checked addition per allocated entry.
    // CEP:EVIDENCE: unit test test_large_alloc_free_lifecycle; Kani harness MEM-b34.
    pub fn live_frames(&self) -> Result<u64, HeapError> {
        let mut live = 0u64;
        let mut index = 0;
        while index < self.regions.len() {
            let region = self.regions[index];
            if region.allocated {
                live = match live.checked_add(region.frame_count as u64) {
                    Some(sum) => sum,
                    None => return Err(HeapError::Overflow),
                };
            }
            index += 1;
        }
        Ok(live)
    }

    /// Frames in free runs (total minus live).
    // CEP:WHAT: Returns the free frame count implied by the total and the live sum.
    // CEP:WHY: design.md 4.3 memory statistics; deriving free from total minus live avoids a third scan and a second summation to prove.
    // CEP:STATUS: complete
    // CEP:FAILURE: Propagates the live sum's Overflow refusal; the subtraction itself is bounded by the partition invariant (live <= total, pinned by MEM-b34), so no silent fallback exists on any path.
    // CEP:ASSUMES: The partition invariant live_frames <= total_frames.
    // CEP:COST: O(registry capacity); the live sum plus one subtraction.
    // CEP:EVIDENCE: unit test test_large_alloc_free_lifecycle; Kani harness MEM-b34.
    pub fn free_frames(&self) -> Result<u64, HeapError> {
        let live = self.live_frames()?;
        Ok(self.total_frames() - live)
    }

    /// Number of registry entries backing live large objects.
    // CEP:WHAT: Counts the allocated region entries.
    // CEP:WHY: The registry-capacity budget (the split path's LargeRegistryFull condition) is observed through the live plus free entry count.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; bounded by the registry length.
    // CEP:ASSUMES: The registry maintains the three-state partition.
    // CEP:COST: O(registry capacity).
    // CEP:EVIDENCE: unit test test_large_alloc_free_lifecycle.
    pub fn live_regions(&self) -> u64 {
        let mut live = 0u64;
        let mut index = 0;
        while index < self.regions.len() {
            if self.regions[index].allocated {
                live += 1;
            }
            index += 1;
        }
        live
    }

    /// Number of registry entries recording free runs.
    // CEP:WHAT: Counts the free-run region entries.
    // CEP:WHY: The fragmentation metric's interpretation (free frames spread over how many runs) needs the run count.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; bounded by the registry length.
    // CEP:ASSUMES: The registry maintains the three-state partition.
    // CEP:COST: O(registry capacity).
    // CEP:EVIDENCE: unit test test_large_fragmentation_and_coalescing.
    pub fn free_regions(&self) -> u64 {
        let mut free = 0u64;
        let mut index = 0;
        while index < self.regions.len() {
            if self.regions[index].is_free() {
                free += 1;
            }
            index += 1;
        }
        free
    }

    /// The largest free run's frame count.
    // CEP:WHAT: Scans the free runs and returns the maximum frame count.
    // CEP:WHY: The largest free run is the largest request the registry can still serve; it is the denominator of the fragmentation metric and the reuse-capacity witness.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the maximum of u32 values needs no widening.
    // CEP:ASSUMES: The registry maintains the three-state partition.
    // CEP:COST: O(registry capacity).
    // CEP:EVIDENCE: unit test test_large_fragmentation_and_coalescing; Kani harness MEM-b34.
    pub fn largest_free_run(&self) -> u64 {
        let mut largest = 0u64;
        let mut index = 0;
        while index < self.regions.len() {
            let region = self.regions[index];
            if region.is_free() && region.frame_count as u64 > largest {
                largest = region.frame_count as u64;
            }
            index += 1;
        }
        largest
    }

    /// External fragmentation in frames: free frames not reachable as one
    /// contiguous run, computed as free frames minus the largest free
    /// run.
    ///
    /// Zero means every free frame is one contiguous run (a fully
    /// coalesced or fully drained registry). The value rises as
    /// interleaved live allocations split the free space and falls back
    /// as coalescing merges drained neighbors; it is the design.md 4.3
    /// fragmentation-accounting metric for the large-object path.
    // CEP:WHAT: Returns the external-fragmentation frame count (free frames minus the largest free run).
    // CEP:WHY: A request larger than the largest free run but smaller than the free frame total fails with LargeBackingExhausted; the metric names exactly those stranded frames, so operators can distinguish pressure (free_frames low) from fragmentation (free_frames high, largest run low).
    // CEP:STATUS: complete
    // CEP:FAILURE: Propagates the free-frames Overflow refusal; the subtraction itself is bounded because the largest run is a subset of the free frames (partition invariant), so no silent fallback exists on any path.
    // CEP:ASSUMES: The partition invariant largest_free_run <= free_frames.
    // CEP:COST: O(registry capacity); the two constituent scans.
    // CEP:EVIDENCE: unit test test_large_fragmentation_and_coalescing; Kani harness MEM-b34.
    // CEP:ID: MEM-a106
    pub fn fragmentation_frames(&self) -> Result<u64, HeapError> {
        Ok(self.free_frames()? - self.largest_free_run())
    }
}
