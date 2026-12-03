// CEP:FILE: source/kernel/civ-heap/src/cache_stats.rs
// CEP:WHAT: Front-end aggregate statistics (design.md 4.3 memory statistics, ticket CEP-106): ClassStats, one class's live, free, and capacity counts, and CacheStats, the cross-slab aggregate (live, free, capacity, and the fragmented-free metric: free slots stranded in partially occupied class slabs) accumulated over the per-class slabs with checked arithmetic.
// CEP:WHY: design.md 4.3 requires cross-slab aggregation of live, free, and capacity statistics and the CEP-106 scope requires fragmentation accounting; the aggregate is computed from the per-class slab counters with checked additions (HeapError::Overflow on domain-exceeding sums, retained defense within the construction ceilings) rather than from mutable front-end counters, so the slabs remain the single source of truth.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: class_stats returns HeapError::InvalidClass for a class outside the table; stats returns HeapError::Overflow only if a checked accumulation leaves the u64 domain (unreachable within the per-class capacity ceilings and retained defense); no panic on any input.
// CEP:ASSUMES: Each class slab maintains its own accounting invariant (live + free == capacity, pinned by the slab's Kani harness MEM-b10); a disabled class contributes zeros to every aggregate.
// CEP:COST: class_stats is O(1); stats is O(class count) with one checked addition per class; allocation-free.
// CEP:EVIDENCE: adversarial matrices in source/kernel/civ-heap/tests/cache_frontend_tests.rs; Kani harness MEM-b37 (aggregate conservation after every bounded operation).
// CEP:SECURITY: Statistics are read-only observations; they leak no slot contents (design.md CIV-REQ-009).

//! Front-end aggregate statistics over the per-class slabs.

use crate::cache::CacheFrontEnd;
use crate::classes::SizeClassTable;
use crate::error::HeapError;

/// One size class's slab statistics.
// CEP:WHAT: The per-class live, free, and capacity counts.
// CEP:WHY: Per-class statistics are the operator's view of which class is under pressure; the aggregate composes from these values so both views share one source of truth.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The counts come from a validated class slab or the zero state of a disabled class.
// CEP:COST: O(1); Copy type with no drop glue.
// CEP:EVIDENCE: unit test test_frontend_aggregate_stats.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClassStats {
    live: u64,
    free: u64,
    capacity: u64,
}

impl ClassStats {
    /// Live slots of the class.
    // CEP:WHAT: Returns the class's live-slot count.
    // CEP:WHY: Per-class pressure observation; the value is the slab's proven counter.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value was read from a slab or is the disabled-class zero.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_frontend_aggregate_stats.
    #[inline]
    pub const fn live(&self) -> u64 {
        self.live
    }

    /// Free slots of the class.
    // CEP:WHAT: Returns the class's free-slot count.
    // CEP:WHY: Per-class capacity observation; the value is the slab's proven capacity minus live.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value was read from a slab or is the disabled-class zero.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_frontend_aggregate_stats.
    #[inline]
    pub const fn free(&self) -> u64 {
        self.free
    }

    /// Slot capacity of the class.
    // CEP:WHAT: Returns the class's slot capacity.
    // CEP:WHY: The denominator of per-class utilization; zero for a disabled class.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value was read from a slab or is the disabled-class zero.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_frontend_aggregate_stats.
    #[inline]
    pub const fn capacity(&self) -> u64 {
        self.capacity
    }
}

/// The cross-slab aggregate statistics of the front end.
///
/// The fragmented-free metric is the free-slot count of classes whose
/// slab is partially occupied (live above zero and free above zero):
/// slots that are free but stranded in a slab that already serves
/// objects, so no other class can use them. Fully idle classes (live
/// zero) and full classes (free zero) contribute nothing: an idle
/// class's whole capacity is reclaimable by construction and a full
/// class has nothing stranded.
// CEP:WHAT: The aggregate live, free, capacity, and fragmented-free counts across the class slabs.
// CEP:WHY: design.md 4.3 aggregate memory statistics plus the CEP-106 fragmentation accounting: one value distinguishes pressure (aggregate free low) from stranding (aggregate free high, much of it fragmented).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The counts were accumulated with checked arithmetic by the stats constructor.
// CEP:COST: O(1); Copy type with no drop glue.
// CEP:EVIDENCE: unit test test_frontend_aggregate_stats; Kani harness MEM-b37.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheStats {
    live: u64,
    free: u64,
    capacity: u64,
    fragmented_free: u64,
}

impl CacheStats {
    /// Live slots across all class slabs.
    // CEP:WHAT: Returns the aggregate live-slot count.
    // CEP:WHY: The primary utilization statistic (design.md 4.3).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value was accumulated from the per-class counters.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_frontend_aggregate_stats.
    #[inline]
    pub const fn live(&self) -> u64 {
        self.live
    }

    /// Free slots across all class slabs.
    // CEP:WHAT: Returns the aggregate free-slot count.
    // CEP:WHY: The aggregate capacity headroom statistic (design.md 4.3).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value was accumulated from the per-class counters.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_frontend_aggregate_stats.
    #[inline]
    pub const fn free(&self) -> u64 {
        self.free
    }

    /// Slot capacity across all class slabs.
    // CEP:WHAT: Returns the aggregate slot capacity.
    // CEP:WHY: The denominator of front-end utilization (design.md 4.3).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value was accumulated from the per-class counters.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_frontend_aggregate_stats.
    #[inline]
    pub const fn capacity(&self) -> u64 {
        self.capacity
    }

    /// Free slots stranded in partially occupied class slabs.
    // CEP:WHAT: Returns the fragmented-free count.
    // CEP:WHY: The CEP-106 fragmentation metric: free capacity that cannot serve any other class.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The value was accumulated from the per-class counters with the partial-occupancy filter.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_frontend_aggregate_stats.
    #[inline]
    pub const fn fragmented_free(&self) -> u64 {
        self.fragmented_free
    }
}

impl<'a> CacheFrontEnd<'a> {
    /// One class's slab statistics.
    // CEP:WHAT: Reads one class's live, free, and capacity counts.
    // CEP:WHY: Per-class statistics are the drill-down of the aggregate; the class bounds check fails closed for classes outside the table.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidClass for a class at or above the class count.
    // CEP:ASSUMES: The class slab, when present, maintains its accounting invariant.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_frontend_aggregate_stats.
    pub fn class_stats(&self, class: u32) -> Result<ClassStats, HeapError> {
        if class >= SizeClassTable::CLASS_COUNT {
            return Err(HeapError::InvalidClass);
        }
        match &self.slabs[class as usize] {
            Some(slab) => Ok(ClassStats {
                live: slab.live_count(),
                free: slab.free_count(),
                capacity: slab.capacity(),
            }),
            None => Ok(ClassStats {
                live: 0,
                free: 0,
                capacity: 0,
            }),
        }
    }

    /// The aggregate statistics across all class slabs.
    // CEP:WHAT: Accumulates live, free, capacity, and fragmented-free counts over the class slabs with checked arithmetic.
    // CEP:WHY: design.md 4.3 requires the cross-slab aggregation and the CEP-106 scope requires it fail-closed: every accumulation is a checked addition whose Overflow refusal propagates instead of wrapping (standards 66.2), and the fragmented-free filter (classes with live and free above zero) names the stranding the metric exists for.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns Overflow only if a checked accumulation leaves the u64 domain (unreachable within the per-class capacity ceilings; retained defense).
    // CEP:ASSUMES: Each class slab maintains its own accounting invariant (MEM-b10); disabled classes contribute zeros.
    // CEP:COST: O(class count); one checked addition per class per counter.
    // CEP:EVIDENCE: unit test test_frontend_aggregate_stats; Kani harness MEM-b37 (aggregate conservation: live plus free equals capacity after every bounded operation).
    // CEP:ID: MEM-a115
    pub fn stats(&self) -> Result<CacheStats, HeapError> {
        let mut live = 0u64;
        let mut free = 0u64;
        let mut capacity = 0u64;
        let mut fragmented_free = 0u64;
        let mut class = 0;
        while class < SizeClassTable::CLASS_COUNT as usize {
            if let Some(slab) = &self.slabs[class] {
                let class_live = slab.live_count();
                let class_free = slab.free_count();
                let class_capacity = slab.capacity();
                live = match live.checked_add(class_live) {
                    Some(sum) => sum,
                    None => return Err(HeapError::Overflow),
                };
                free = match free.checked_add(class_free) {
                    Some(sum) => sum,
                    None => return Err(HeapError::Overflow),
                };
                capacity = match capacity.checked_add(class_capacity) {
                    Some(sum) => sum,
                    None => return Err(HeapError::Overflow),
                };
                if class_live > 0 && class_free > 0 {
                    fragmented_free = match fragmented_free.checked_add(class_free) {
                        Some(sum) => sum,
                        None => return Err(HeapError::Overflow),
                    };
                }
            }
            class += 1;
        }
        Ok(CacheStats {
            live,
            free,
            capacity,
            fragmented_free,
        })
    }
}
