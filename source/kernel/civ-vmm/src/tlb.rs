// CEP:FILE: source/kernel/civ-vmm/src/tlb.rs
// CEP:WHAT: The deferred TLB invalidation model: a bounded FIFO ring of pending invalidation events (virtual address plus reason: unmapped, protected, 2 MiB large-page unmapped, 1 GiB huge-page unmapped, leaf split, pages coalesced) with a generation counter, exact enqueue accounting, and a capacity-checked drain.
// CEP:WHY: design.md 4.2 requires TLB invalidation and shootdown coordination and design.md 4.5 requires no stale mapping after required invalidation; the ring makes the obligation mechanical: every completed unmap, protect, split, or coalesce queues exactly one event before mutating, a full ring aborts the operation fail-closed (invalidation is correctness-critical, so the alternative of succeeding without a queued event would mint a stale mapping by construction), and drain returns events in FIFO order while advancing the generation that orders shootdown batches; split and coalesce (ticket CEP-100) queue events because the covering translation's granularity changed, and a shootdown coordinator that flushes the region before any finer-granularity permission change lands needs the event to order that flush.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: enqueue returns VmmError::TlbFull when the ring is at capacity (the caller aborts its operation before mutating); drain_into returns VmmError::InvalidArgument when the output buffer is smaller than the pending count and drains nothing on that path; both are total and panic-free; no allocation, no I/O.
// CEP:ASSUMES: Single-CPU queue discipline; the multiprocessor shootdown IPI protocol, per-CPU TLB flushes, and the real INVLPG/CR3 interfaces are UNDEFINED at this increment (kernel-core scope) and the ring models only the ordering and accounting obligation; RING_CAPACITY (16) is a named configuration constant, not a silent assumption; a drain of an empty ring succeeds with count zero and does not bump the generation (a no-op drain completes no shootdown).
// CEP:COST: O(1) enqueue; O(pending) drain copy; O(1) accessors.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/vmm_mapping_tests.rs (TLB matrix MEM-c06); Kani proofs proof_unmap_queues_exactly_one_invalidation, proof_map_unmap_inverse.
// CEP:SECURITY: The ring is the accounting for the no-stale-mapping obligation (design.md 4.5); its full condition is a typed abort, never a silent drop of a required invalidation.

//! The deferred TLB invalidation ring.

use crate::error::VmmError;

/// Capacity of the pending-invalidation ring.
// CEP:WHAT: Ring capacity constant.
// CEP:WHY: The bound is a target configuration value (standards Law 7): it sizes the worst-case shootdown batch before the fail-closed abort; 16 is the model's declared value, re-tunable when the kernel-core increment defines the real shootdown batch.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: A shootdown batch of up to 16 pending events covers the model's single-CPU queue discipline; exceeding it aborts mapping operations fail-closed rather than silently dropping events.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm TLB matrix (MEM-c06).
pub const RING_CAPACITY: usize = 16;

/// Why one invalidation event was queued.
// CEP:WHAT: The invalidation reason enum.
// CEP:WHY: Shootdown handling differs by what changed (unmapped pages must not be re-cached, protected permissions must be re-fetched, and region-wide changes must flush every cached translation covering the region), so the reason travels with the event.
// CEP:STATUS: complete
// CEP:FAILURE: none; closed variant set.
// CEP:ASSUMES: The six reasons cover every invalidating operation in this crate (unmap_4k, protect, unmap_2m, unmap_1g, the split_leaf_2m and split_leaf_1g pair, and the coalesce_pages_2m and coalesce_pages_1g pair).
// CEP:COST: O(1) copy.
// CEP:EVIDENCE: cargo test -p civ-vmm TLB matrix (MEM-c06); split and coalesce matrices (MEM-c16, MEM-c17).
// CEP:SECURITY: Reason data drives the future shootdown's flush width; no reason value grants access.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum TlbEventKind {
    /// A 4 KiB leaf was unmapped at the event's address.
    Unmapped,
    /// A covering leaf's permissions were replaced at the event's address.
    Protect,
    /// A 2 MiB large page was unmapped at the event's address.
    LargePage,
    /// A 1 GiB huge page was unmapped at the event's address (ticket
    /// CEP-102): the flush width is the whole 1 GiB region.
    HugePage,
    /// A large leaf was split into finer mappings at the event's address
    /// (ticket CEP-100): the covering translation's granularity changed, so
    /// the whole pre-split leaf region must be re-walked before any
    /// finer-granularity permission change lands.
    Split,
    /// Finer mappings were coalesced into one leaf at the event's address
    /// (ticket CEP-100): the whole coalesced region must be re-walked.
    Coalesce,
}

/// One pending invalidation event: a virtual address and its reason.
// CEP:WHAT: The invalidation event value type.
// CEP:WHY: The ring stores exactly what a shootdown needs: which address went stale and why; no page-table internals travel with it.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain value type.
// CEP:ASSUMES: The address is the operation's base virtual address (aligned to the affected leaf's granularity).
// CEP:COST: O(1) copy.
// CEP:EVIDENCE: cargo test -p civ-vmm TLB matrix (MEM-c06).
// CEP:SECURITY: Events carry no physical addresses or flags, so a leaked event reveals only which virtual address changed.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct TlbEvent {
    /// The virtual address whose mapping changed.
    pub va: u64,
    /// Why the invalidation is required.
    pub kind: TlbEventKind,
}

/// The bounded FIFO ring of pending invalidation events.
// CEP:WHAT: The pending-invalidation ring with generation counter.
// CEP:WHY: design.md 4.2 TLB invalidation and shootdown coordination modeled as an explicit bounded queue with a generation that orders drain batches; the bound makes overflow a typed, fail-closed condition instead of unbounded memory.
// CEP:STATUS: complete
// CEP:FAILURE: See the file header; every failure is typed and mutates nothing.
// CEP:ASSUMES: Single-owner discipline; capacity is RING_CAPACITY.
// CEP:COST: O(1) enqueue, O(pending) drain.
// CEP:EVIDENCE: cargo test -p civ-vmm TLB matrix (MEM-c06); Kani proofs proof_unmap_queues_exactly_one_invalidation.
// CEP:SECURITY: Full-ring abort keeps the no-stale-mapping obligation sound (design.md 4.5).
#[derive(Debug)]
pub struct TlbRing {
    /// Storage slots; slots below the occupied span are always populated.
    events: [Option<TlbEvent>; RING_CAPACITY],
    /// Index of the oldest pending event.
    head: usize,
    /// Number of pending events.
    len: usize,
    /// Count of completed drain batches that removed at least one event.
    generation: u64,
}

impl TlbRing {
    /// An empty ring at generation zero.
    // CEP:WHAT: Ring constructor.
    // CEP:WHY: A named empty value makes the initial-state contract mechanical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(RING_CAPACITY) initialization.
    // CEP:EVIDENCE: cargo test -p civ-vmm TLB matrix (MEM-c06).
    pub const fn new() -> Self {
        Self {
            events: [None; RING_CAPACITY],
            head: 0,
            len: 0,
            generation: 0,
        }
    }

    /// Queues one invalidation event.
    ///
    /// The event lands at the FIFO tail; a full ring is a typed
    /// [`VmmError::TlbFull`] and mutates nothing, so the mapping operation
    /// that needs the invalidation can abort before touching any entry.
    // CEP:WHAT: Enqueues one event at the FIFO tail.
    // CEP:WHY: Every completed unmap or protect must leave exactly one queued event for the affected address (design.md 4.5 no stale mapping after required invalidation); making enqueue the operation's pre-mutation step turns a full ring into a transactional abort instead of a lost invalidation.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::TlbFull at capacity; the ring is unchanged on that path; total and panic-free.
    // CEP:ASSUMES: head and len are at most RING_CAPACITY, so the slot arithmetic cannot overflow.
    // CEP:COST: O(1): one bounds check, one store, one increment.
    // CEP:EVIDENCE: cargo test -p civ-vmm TLB matrix (MEM-c06); Kani proof proof_unmap_queues_exactly_one_invalidation.
    // CEP:SECURITY: Fail-closed capacity: invalidations are never silently dropped.
    pub fn enqueue(&mut self, va: u64, kind: TlbEventKind) -> Result<(), VmmError> {
        if self.len == RING_CAPACITY {
            return Err(VmmError::TlbFull);
        }
        let slot = (self.head + self.len) % RING_CAPACITY;
        self.events[slot] = Some(TlbEvent { va, kind });
        self.len += 1;
        Ok(())
    }

    /// Drains every pending event into `out`, in FIFO order.
    ///
    /// The buffer must hold every pending event: a smaller buffer is a
    /// typed [`VmmError::InvalidArgument`] and drains nothing (a partial
    /// drain would split one shootdown batch in two without a generation
    /// boundary). A successful drain that removed at least one event bumps
    /// the generation exactly once; draining an empty ring succeeds with
    /// count zero and leaves the generation unchanged.
    // CEP:ID: MEM-a40
    // CEP:WHAT: Drains all pending events FIFO into a caller buffer, capacity-checked, advancing the generation once per non-empty drain.
    // CEP:WHY: design.md 4.2 shootdown coordination consumes completed batches in order; FIFO order preserves the enqueue order of the invalidations, the capacity check keeps a batch atomic, and the generation gives the coordinator a monotonic batch number to wait on.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::InvalidArgument when out.len() is below the pending count; nothing is drained and the generation is unchanged on that path; total and panic-free.
    // CEP:ASSUMES: Slots below the occupied span are always populated (ring invariant), so the copy sees no holes.
    // CEP:COST: O(pending) copies plus O(1) bookkeeping.
    // CEP:EVIDENCE: cargo test -p civ-vmm TLB matrix (MEM-c06); Kani proof proof_unmap_queues_exactly_one_invalidation.
    // CEP:SECURITY: The returned count equals the events actually handed to the coordinator; no event is lost or duplicated by the drain itself.
    pub fn drain_into(&mut self, out: &mut [TlbEvent]) -> Result<usize, VmmError> {
        let pending = self.len;
        if out.len() < pending {
            return Err(VmmError::InvalidArgument);
        }
        for (offset, target) in out.iter_mut().enumerate().take(pending) {
            let slot = (self.head + offset) % RING_CAPACITY;
            if let Some(event) = self.events[slot] {
                *target = event;
            }
        }
        self.len = 0;
        self.head = 0;
        if pending > 0 {
            self.generation += 1;
        }
        Ok(pending)
    }

    /// Number of pending events.
    // CEP:WHAT: Pending-count accessor.
    // CEP:WHY: The exactly-one-event-per-unmap invariant is observable only through this count.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Maintained by enqueue and drain.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm TLB matrix (MEM-c06); Kani proof proof_unmap_queues_exactly_one_invalidation.
    #[inline]
    pub const fn pending_count(&self) -> usize {
        self.len
    }

    /// Count of completed non-empty drain batches.
    // CEP:WHAT: Generation accessor.
    // CEP:WHY: The shootdown coordinator orders batches by this monotonic counter.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Bumps once per non-empty drain; never wraps within the model's lifetime (u64).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm TLB matrix (MEM-c06).
    #[inline]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

impl Default for TlbRing {
    // CEP:WHAT: Default ring (empty, generation zero).
    // CEP:WHY: The clippy new-without-Default contract; semantically identical to new.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(RING_CAPACITY).
    // CEP:EVIDENCE: cargo test -p civ-vmm TLB matrix (MEM-c06).
    fn default() -> Self {
        Self::new()
    }
}
