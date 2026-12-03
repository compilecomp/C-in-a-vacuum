// CEP:FILE: source/kernel/civ-vmm/src/iotlb.rs
// CEP:WHAT: The deferred device (IOTLB) invalidation model for the IOMMU second-level surface (ticket CEP-101): a bounded FIFO ring of pending device invalidation events (device address plus reason: a device page unmapped, a DMA window revoked) with a generation counter, exact enqueue accounting, and a capacity-checked drain, mirroring tlb.rs's FIFO and generation discipline exactly.
// CEP:WHY: design.md 4.5 (no unauthorized DMA access, no stale mapping after required invalidation, per the rev 1.1 4.5 memory-correctness list) and design.md 5.4.3 (unmapping does not complete until required IOMMU invalidations are complete) make device-side invalidation a first-class obligation, not an afterthought of the CPU TLB: the device ring is the accounting structure that makes "every completed device unmap or window revocation queues exactly one event before any mutation" mechanical, and a full ring is a typed fail-closed abort instead of a silently dropped device invalidation; a parallel typed enum keeps the device reasons out of the CPU TlbEventKind taxonomy (the CPU ring's reasons name CPU-granularity changes, the device ring's name DMA grant changes), which is why TlbEventKind was not extended.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: enqueue returns VmmError::IotlbFull when the ring is at capacity (the caller aborts its operation before mutating); drain_into returns VmmError::InvalidArgument when the output buffer is smaller than the pending count and drains nothing on that path; both are total and panic-free; no allocation, no I/O.
// CEP:ASSUMES: Single-device queue discipline (one ring per DeviceSpace); the real hardware IOTLB invalidation descriptor issue and completion (the VT-d invalidation queue registers and the invalidation-completion wait) are port scope, kernel-core; the multiprocessor/device-parallel interleaving contract is UNDEFINED at this increment and the ring models only the ordering and accounting obligation, exactly as the CPU ring does; IOTLB_RING_CAPACITY (16) is a named configuration constant matching the CPU ring's declared batch, re-tunable when the kernel-core increment defines the real device shootdown batch; a drain of an empty ring succeeds with count zero and does not bump the generation (a no-op drain completes no device shootdown).
// CEP:COST: O(1) enqueue; O(pending) drain copy; O(1) accessors.
// CEP:EVIDENCE: unit tests in source/kernel/civ-vmm/tests/iommu/ (device ring matrix MEM-c21); Kani harnesses in src/proofs_iommu.rs, src/proofs_iommu_txn.rs, and src/proofs_iommu_window.rs (MEM-b23 through MEM-b34, registered UNVERIFIED pending the central run).
// CEP:SECURITY: The ring is the accounting for the no-stale-device-mapping obligation (design.md 4.5, 5.4.3); its full condition is a typed abort, never a silent drop of a required device invalidation, and events carry no physical addresses or permissions.

//! The deferred device (IOTLB) invalidation ring.

use crate::error::VmmError;

/// Capacity of the pending device-invalidation ring.
// CEP:WHAT: Device ring capacity constant.
// CEP:WHY: The bound is a target configuration value (standards Law 7): it sizes the worst-case device shootdown batch before the fail-closed abort; 16 matches the CPU ring's declared batch so one drain policy covers both, re-tunable when the kernel-core increment defines the real device invalidation queue depth.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: A device shootdown batch of up to 16 pending events covers the model's single-device queue discipline; exceeding it aborts device operations fail-closed rather than silently dropping events.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: cargo test -p civ-vmm device ring matrix (MEM-c21).
pub const IOTLB_RING_CAPACITY: usize = 16;

/// Why one device invalidation event was queued.
// CEP:WHAT: The device invalidation reason enum.
// CEP:WHY: Device shootdown handling differs by what changed (an unmapped device page must not be re-cached by the device's translation caches, and a revoked DMA window frees a whole grant range at once, so the flush width differs between the two), so the reason travels with the event exactly as the CPU ring's reasons do.
// CEP:STATUS: complete
// CEP:FAILURE: none; closed variant set.
// CEP:ASSUMES: The two reasons cover every invalidating device operation in this crate (unmap_iova and unmap_dma_window); grants queue nothing because a new grant makes no previously-cached translation stale.
// CEP:COST: O(1) copy.
// CEP:EVIDENCE: cargo test -p civ-vmm device ring matrix (MEM-c21).
// CEP:SECURITY: Reason data drives the future device shootdown's flush width; no reason value grants access.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum IotlbEventKind {
    /// A mapped device page was unmapped at the event's address.
    DmaUnmapped,
    /// A granted DMA window was revoked at the event's address (the whole
    /// grant range went stale at once).
    DmaWindowRevoked,
}

/// One pending device invalidation event: a device address and its reason.
// CEP:WHAT: The device invalidation event value type.
// CEP:WHY: The ring stores exactly what a device shootdown needs: which device address went stale and why; no page-table internals travel with it.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain value type.
// CEP:ASSUMES: The address is the operation's base device address (page-aligned for page unmappings, window-base-aligned for revocations).
// CEP:COST: O(1) copy.
// CEP:EVIDENCE: cargo test -p civ-vmm device ring matrix (MEM-c21).
// CEP:SECURITY: Events carry no physical addresses or permissions, so a leaked event reveals only which device address changed.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct IotlbEvent {
    /// The device address whose grant changed.
    pub iova: u64,
    /// Why the invalidation is required.
    pub kind: IotlbEventKind,
}

/// The bounded FIFO ring of pending device invalidation events.
// CEP:WHAT: The pending device-invalidation ring with generation counter.
// CEP:WHY: design.md 5.4.3 requires unmapping not to complete until required IOMMU invalidations are complete; modeling the device invalidation obligation as an explicit bounded queue with a generation that orders drain batches mirrors the CPU ring's proven discipline exactly, and the bound makes overflow a typed, fail-closed condition instead of unbounded memory.
// CEP:STATUS: complete
// CEP:FAILURE: See the file header; every failure is typed and mutates nothing.
// CEP:ASSUMES: Single-owner discipline (one DeviceSpace owns one ring); capacity is IOTLB_RING_CAPACITY.
// CEP:COST: O(1) enqueue, O(pending) drain.
// CEP:EVIDENCE: cargo test -p civ-vmm device ring matrix (MEM-c21); Kani harnesses proof_exactly_one_iotlb_event and proof_dma_window_revocation_transactional.
// CEP:SECURITY: Full-ring abort keeps the no-stale-device-mapping obligation sound (design.md 4.5, 5.4.3).
#[derive(Debug)]
pub struct IotlbRing {
    /// Storage slots; slots below the occupied span are always populated.
    events: [Option<IotlbEvent>; IOTLB_RING_CAPACITY],
    /// Index of the oldest pending event.
    head: usize,
    /// Number of pending events.
    len: usize,
    /// Count of completed drain batches that removed at least one event.
    generation: u64,
}

impl IotlbRing {
    /// An empty device ring at generation zero.
    ///
    /// The fresh state of a device space's invalidation queue.
    // CEP:ID: MEM-a93
    // CEP:WHAT: Constructs the empty device invalidation ring at generation zero.
    // CEP:WHY: ticket CEP-101 requires a device-side invalidation queue per device address space; a named empty value makes the initial-state contract mechanical and identical to the CPU ring's.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(IOTLB_RING_CAPACITY) initialization.
    // CEP:EVIDENCE: cargo test -p civ-vmm device ring matrix (MEM-c21).
    // CEP:SECURITY: A fresh device space carries no outstanding invalidation obligation.
    pub const fn new() -> Self {
        Self {
            events: [None; IOTLB_RING_CAPACITY],
            head: 0,
            len: 0,
            generation: 0,
        }
    }

    /// Queues one device invalidation event.
    ///
    /// The event lands at the FIFO tail; a full ring is a typed
    /// [`VmmError::IotlbFull`] and mutates nothing, so the device operation
    /// that needs the invalidation can abort before touching any entry.
    // CEP:ID: MEM-a94
    // CEP:WHAT: Enqueues one device invalidation event at the FIFO tail.
    // CEP:WHY: Every completed device unmap or DMA window revocation must leave exactly one queued event for the affected device address (design.md 4.5 no stale mapping after required invalidation, 5.4.3 invalidation completion); making enqueue the operation's pre-mutation step turns a full ring into a transactional abort instead of a lost device invalidation.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::IotlbFull at capacity; the ring is unchanged on that path; total and panic-free.
    // CEP:ASSUMES: head and len are at most IOTLB_RING_CAPACITY, so the slot arithmetic cannot overflow.
    // CEP:COST: O(1): one bounds check, one store, one increment.
    // CEP:EVIDENCE: cargo test -p civ-vmm device ring matrix (MEM-c21); Kani harness proof_unmap_iova_ring_full_transactional.
    // CEP:SECURITY: Fail-closed capacity: device invalidations are never silently dropped.
    pub fn enqueue(&mut self, iova: u64, kind: IotlbEventKind) -> Result<(), VmmError> {
        if self.len == IOTLB_RING_CAPACITY {
            return Err(VmmError::IotlbFull);
        }
        let slot = (self.head + self.len) % IOTLB_RING_CAPACITY;
        self.events[slot] = Some(IotlbEvent { iova, kind });
        self.len += 1;
        Ok(())
    }

    /// Drains every pending device event into `out`, in FIFO order.
    ///
    /// The buffer must hold every pending event: a smaller buffer is a
    /// typed [`VmmError::InvalidArgument`] and drains nothing (a partial
    /// drain would split one device shootdown batch in two without a
    /// generation boundary). A successful drain that removed at least one
    /// event bumps the generation exactly once; draining an empty ring
    /// succeeds with count zero and leaves the generation unchanged.
    // CEP:ID: MEM-a95
    // CEP:WHAT: Drains all pending device events FIFO into a caller buffer, capacity-checked, advancing the generation once per non-empty drain.
    // CEP:WHY: design.md 5.4.3 (unmapping does not complete until required IOMMU invalidations are complete) consumes completed batches in order; FIFO order preserves the enqueue order of the device invalidations, the capacity check keeps a batch atomic, and the generation gives the coordinator a monotonic batch number to wait on, exactly as the CPU ring's drain does.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns VmmError::InvalidArgument when out.len() is below the pending count; nothing is drained and the generation is unchanged on that path; total and panic-free.
    // CEP:ASSUMES: Slots below the occupied span are always populated (ring invariant), so the copy sees no holes.
    // CEP:COST: O(pending) copies plus O(1) bookkeeping.
    // CEP:EVIDENCE: cargo test -p civ-vmm device ring matrix (MEM-c21); Kani harness proof_exactly_one_iotlb_event.
    // CEP:SECURITY: The returned count equals the events actually handed to the coordinator; no device event is lost or duplicated by the drain itself.
    pub fn drain_into(&mut self, out: &mut [IotlbEvent]) -> Result<usize, VmmError> {
        let pending = self.len;
        if out.len() < pending {
            return Err(VmmError::InvalidArgument);
        }
        for (offset, target) in out.iter_mut().enumerate().take(pending) {
            let slot = (self.head + offset) % IOTLB_RING_CAPACITY;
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

    /// Number of pending device events.
    // CEP:ID: MEM-a96
    // CEP:WHAT: Pending-count accessor.
    // CEP:WHY: The exactly-one-event-per-device-unmap invariant is observable only through this count.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Maintained by enqueue and drain.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm device ring matrix (MEM-c21); Kani harness proof_exactly_one_iotlb_event.
    #[inline]
    pub const fn pending_count(&self) -> usize {
        self.len
    }

    /// Count of completed non-empty device drain batches.
    // CEP:ID: MEM-a97
    // CEP:WHAT: Generation accessor.
    // CEP:WHY: The device shootdown coordinator orders batches by this monotonic counter, mirroring the CPU ring's batch ordering.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Bumps once per non-empty drain; never wraps within the model's lifetime (u64).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-vmm device ring matrix (MEM-c21).
    #[inline]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

impl Default for IotlbRing {
    // CEP:WHAT: Default device ring (empty, generation zero).
    // CEP:WHY: The clippy new-without-Default contract; semantically identical to new.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(IOTLB_RING_CAPACITY).
    // CEP:EVIDENCE: cargo test -p civ-vmm device ring matrix (MEM-c21).
    fn default() -> Self {
        Self::new()
    }
}
