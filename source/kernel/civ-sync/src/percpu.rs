// CEP:FILE: source/kernel/civ-sync/src/percpu.rs
// CEP:WHAT: The per-CPU synchronization model (design.md 3.5.5 locking policy, ticket CEP-98): a fixed array of per-CPU lock slots indexed by cpu id over caller-provided backing, each slot an independent ticket-form lock state machine, with the id-bounds refusal and the slot-locality property (an operation on one cpu mutates exactly its own slot).
// CEP:WHY: design.md 3.5.5 requires per-CPU variants of the core primitives to minimize synchronization contention (CIV-REQ-016) and design.md 3.5.1 requires every primitive to declare contention behavior; the model-level content of a per-CPU lock is the locality invariant (slot i's state moves only through cpu-i operations) plus the fail-closed id bounds, both provable before the kernel port pays for real per-CPU storage, preemption masking, and cache-line placement (ticket CEP-96).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: acquire, release, and every accessor return CpuIdOutOfRange for a cpu id outside the backing array's bounds without touching any slot; acquire returns TicketOverflow at a slot's u64 ticket ceiling; release returns NotHeld when the slot is unlocked; every error leaves every slot unchanged; no panic on any input.
// CEP:ASSUMES:
// CEP:PORT-ORDERING: the port's realization is one ticket-form lock word per CPU's local storage (per-CPU data reached through this-cpu addressing with preemption or interrupt masking, never a shared cache line), with the same LOCK XADD ticket/service counter ordering recorded for the single ticket lock (fetch_add AcqRel allocation, Acquire spin observation, Release service store; ticket CEP-96; the per-CPU addressing, the preemption/interrupt masking, and the cache-line placement are the port proper). Cpu ids are untrusted u32 values validated against the backing length; the slot array is caller-owned and exclusively borrowed; usize is at least 32 bits so the u32-to-usize index cast is lossless (64-bit targets per the workspace); a thread acquires its slot only on the cpu it currently runs on and does not migrate while holding it (a per-CPU lock is CPU-local by discipline; cross-CPU acquire of the same slot is a caller defect the per-slot state machine still refuses as contention); the model is single-owner and deterministic.
// CEP:COST: construction O(slots) (one-time zeroing of the untrusted backing); acquire, release, and accessors O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-sync/tests/percpu_tests.rs; registry entries CS-a156/CS-a157.
// CEP:SECURITY: Cpu ids are untrusted (threat model TM-2): an out-of-range id fails closed against every slot, a slot's counters never wrap, and no operation can touch a slot other than the indexed one (the locality property is the security-relevant one: cross-slot state cannot be corrupted through any single-cpu call).

//! Per-CPU lock slots: contention-free local locking by construction.

use crate::error::SyncError;
use crate::ticket_lock::Ticket;

/// One CPU's lock slot: an independent ticket-form lock state
/// (`next_ticket`, `now_serving`).
// CEP:WHAT: The per-CPU slot record: one u64 ticket-allocation counter and one u64 service counter per CPU.
// CEP:WHY: The slot is the backing's entry type (caller-provided arrays need a nameable, constructible element) and carries exactly the ticket lock's two-counter state, so the per-slot mutual-exclusion and fairness arguments are the ticket lock's own arguments applied per CPU.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data with no failure paths of its own.
// CEP:ASSUMES: Transitions are enforced exclusively by PerCpuLock; enforced by private mutation through the lock's checked operations (the pub from_counters restoration constructor validates the invariant it can check).
// CEP:COST: O(1) per access; Copy type with no drop glue.
// CEP:EVIDENCE: cargo test -p civ-sync percpu suite.
// CEP:SECURITY: The slot's counters are its CPU's private authority; no cross-slot authority exists.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PerCpuSlot {
    next_ticket: u64,
    now_serving: u64,
}

impl PerCpuSlot {
    /// The freshly initialized, unlocked slot.
    // CEP:WHAT: Constructs the unlocked slot at counters (0, 0).
    // CEP:WHY: Callers size their backing with fixed arrays; the constructor makes the fill mechanical, and PerCpuLock::new re-zeroes the whole backing anyway (the untrusted-backing discipline).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: cargo test -p civ-sync test_percpu_bounds_refusals_and_locality.
    // CEP:SECURITY: The fresh slot grants no authority.
    pub const fn unused() -> Self {
        Self {
            next_ticket: 0,
            now_serving: 0,
        }
    }

    /// Restores a slot from an explicit counter pair (test geometry and
    /// state migration).
    ///
    /// Refuses `now_serving > next_ticket` with
    /// `SyncError::InvalidArgument` (that pair is unreachable through the
    /// checked transitions and must not be injectable).
    // CEP:WHAT: Restores a slot from an explicit (next_ticket, now_serving) pair, refusing the invariant-violating order.
    // CEP:WHY: The ceiling-boundary test needs to place a slot at next_ticket == u64::MAX without 2^64 acquires; the validated restoration constructor is the same honest pattern TicketLock::from_counters uses, keeping the invariant now_serving <= next_ticket un-injectable.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidArgument for now_serving > next_ticket; no state exists on error.
    // CEP:ASSUMES: Used for test geometry and port-side state migration only; the runtime transitions never read an injected pair.
    // CEP:COST: O(1); one comparison.
    // CEP:EVIDENCE: cargo test -p civ-sync test_percpu_ceiling_and_state_machine.
    // CEP:SECURITY: TM-2: an invariant-violating pair is refused rather than silently adopted.
    pub const fn from_counters(next_ticket: u64, now_serving: u64) -> Result<Self, SyncError> {
        if now_serving > next_ticket {
            return Err(SyncError::InvalidArgument);
        }
        Ok(Self {
            next_ticket,
            now_serving,
        })
    }
}

/// The per-CPU lock array: one ticket-form slot per cpu id over
/// caller-provided backing.
///
/// # State, transitions, and the locality property
///
/// Each slot is an independent ticket lock: `acquire(cpu)` issues the
/// slot's pre-increment `next_ticket` (the FIFO ticket for that CPU's
/// local lock), `release(cpu)` advances the slot's `now_serving`, and the
/// slot is held iff `now_serving < next_ticket`. Invariants:
///
/// 1. Per slot, `now_serving <= next_ticket` at all times (release
///    refuses `NotHeld` at equality; from_counters refuses the bad
///    order).
/// 2. Neither counter wraps: `acquire` fails closed with
///    `SyncError::TicketOverflow` when the slot's `next_ticket` is
///    `u64::MAX` (the ticket CEP-97 lifetime bound, applied per CPU).
/// 3. **Locality**: an operation indexed by cpu `i` reads and writes
///    exactly slot `i`; every other slot is byte-for-byte unchanged (the
///    model-level witness of contention-freedom across CPUs — the port's
///    cache-line placement realizes it in hardware).
/// 4. Id bounds: a cpu id outside `[0, slots.len())` fails closed with
///    `SyncError::CpuIdOutOfRange` on every operation, with no slot
///    touched.
///
/// # Linearization points (design.md 3.5, design.md 13.2)
///
/// * `acquire`: the indexed slot's `next_ticket` increment (one
///   transition). Intended x86-64 mapping: `LOCK XADD` on the slot's
///   ticket word, reached through this-cpu addressing with preemption or
///   interrupt masking so the word is never contended cross-CPU.
///   Modeled memory-ordering contract: the same AcqRel allocation /
///   Acquire observation / Release service contract as the single ticket
///   lock, scoped to the slot.
/// * `release`: the indexed slot's `now_serving` increment (`LOCK
///   INC`/`LOCK XADD`); Release ordering on the handoff edge.
///
/// # Model boundary
///
/// This type models per-slot lock state and the locality discipline.
/// Real per-CPU storage (this-cpu addressing), preemption/interrupt
/// masking (the local-lock discipline), hotplug (slot offline), and
/// migration-while-held policy are the kernel port's scope (ticket
/// CEP-96).
// CEP:WHAT: The per-CPU lock array: bounded-index access to independent per-slot ticket state machines with the id-bounds refusal, per-slot mutual exclusion, and the cross-slot locality property.
// CEP:WHY: design.md 3.5.5's per-CPU variants exist to keep synchronization contention local (CIV-REQ-016); the model pins the two properties that make per-CPU locking sound (per-slot mutual exclusion and slot locality under untrusted cpu ids) before the port pays for the addressing and masking machinery.
// CEP:STATUS: complete
// CEP:FAILURE: CpuIdOutOfRange for out-of-bounds ids on every operation with no slot touched; TicketOverflow at a slot's u64 ceiling; NotHeld on an unlocked slot's release; all with every slot unchanged; no panic.
// CEP:ASSUMES: Untrusted u32 cpu ids against the backing length; 64-bit usize for the lossless index cast; CPU-local acquire discipline (no migration while held); single-owner deterministic model (realization is port scope, ticket CEP-96).
// CEP:COST: construction O(slots); operations O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in tests/percpu_tests.rs.
// CEP:SECURITY: TM-2: out-of-range ids fail closed against every slot; locality keeps cross-slot state uncorruptible through any single call.
#[derive(Debug)]
pub struct PerCpuLock<'a> {
    slots: &'a mut [PerCpuSlot],
}

impl<'a> PerCpuLock<'a> {
    /// Constructs the lock array, initializing every slot of the
    /// caller's backing to the fresh unlocked state.
    ///
    /// The backing length is the CPU capacity (and the cpu-id bound).
    /// The whole backing is re-initialized because its prior contents
    /// are untrusted: no slot's state is inherited from garbage memory.
    // CEP:WHAT: Constructs the per-CPU lock array over caller-provided backing, zero-initializing every slot.
    // CEP:WHY: The slot counters are persistent state (unlike the wait queues' opaque live-ring discipline), so the untrusted-backing rule requires construction to establish the invariant now_serving <= next_ticket == 0 in every slot rather than trusting the caller's fill.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function (a zero-length backing yields a degenerate array whose every operation refuses CpuIdOutOfRange, a legal object).
    // CEP:ASSUMES: The caller owns the backing exclusively for the lock's lifetime; the backing length is the system's CPU capacity.
    // CEP:COST: O(slots) one-time initialization.
    // CEP:EVIDENCE: cargo test -p civ-sync test_percpu_bounds_refusals_and_locality.
    // CEP:SECURITY: No state from the untrusted backing survives construction.
    #[inline]
    pub fn new(slots: &'a mut [PerCpuSlot]) -> Self {
        let mut index = 0;
        while index < slots.len() {
            slots[index] = PerCpuSlot::unused();
            index += 1;
        }
        Self { slots }
    }

    /// Allocates the indexed CPU's next ticket, advancing that slot's
    /// allocation counter by one.
    ///
    /// Returns the issued [`Ticket`] — the caller's position in that
    /// CPU's local FIFO service order. Refused with
    /// `SyncError::CpuIdOutOfRange` for an out-of-bounds cpu id and with
    /// `SyncError::TicketOverflow` at the slot's `u64` ceiling; both
    /// leave every slot unchanged.
    // CEP:ID: CS-a156
    // CEP:WHAT: Applies the indexed slot's ticket allocation: issues the pre-increment next_ticket and advances the counter by exactly one, refusing out-of-bounds cpu ids (CpuIdOutOfRange) and the slot ceiling (TicketOverflow) without touching any slot.
    // CEP:WHY: design.md 3.5.5 per-CPU spinlocks with the mandated linearization-point declaration; per-slot ticket semantics carry the ticket lock's fairness and no-ABA arguments to the per-CPU form, and the bounds refusal is the untrusted-id fail-closed boundary (TM-2) the port's this-cpu addressing relies on.
    // CEP:STATUS: complete
    // CEP:FAILURE: CpuIdOutOfRange for cpu >= the backing length and TicketOverflow when the slot's next_ticket is u64::MAX; every slot unchanged on both; no panic (the guarded increment cannot overflow).
    // CEP:ASSUMES: The caller runs on the indexed cpu (CPU-local discipline; cross-CPU acquisition of one slot is refused as contention in the port's retry loop, never silent); the LOCK XADD realization is the port scope (ticket CEP-96).
    // CEP:COST: O(1); one bounds check and one increment.
    // CEP:EVIDENCE: cargo test -p civ-sync test_percpu_bounds_refusals_and_locality, test_percpu_ceiling_and_state_machine.
    // CEP:SECURITY: TM-2: an out-of-range id touches nothing; the slot's counter cannot wrap.
    pub fn acquire(&mut self, cpu: u32) -> Result<Ticket, SyncError> {
        let slot = self.slot_mut(cpu)?;
        if slot.next_ticket == u64::MAX {
            return Err(SyncError::TicketOverflow);
        }
        let ticket = Ticket::from_raw(slot.next_ticket);
        slot.next_ticket += 1;
        Ok(ticket)
    }

    /// Applies the indexed CPU's service transition, advancing that
    /// slot's service counter by one.
    ///
    /// Refused with `SyncError::CpuIdOutOfRange` for an out-of-bounds id
    /// and with `SyncError::NotHeld` when the slot is unlocked; both
    /// leave every slot unchanged.
    // CEP:ID: CS-a157
    // CEP:WHAT: Applies the indexed slot's release: advances now_serving by exactly one, refusing out-of-bounds cpu ids (CpuIdOutOfRange) and release without a holder (NotHeld) without touching any slot.
    // CEP:WHY: design.md 3.5.5 per-CPU spinlocks' release half; the NotHeld refusal keeps the per-slot service counter from advancing past allocation (the invariant that makes the slot's FIFO order and ABA-freedom arguments hold per CPU).
    // CEP:STATUS: complete
    // CEP:FAILURE: CpuIdOutOfRange for cpu >= the backing length and NotHeld when now_serving == next_ticket; every slot unchanged on both; no panic.
    // CEP:ASSUMES: The releasing caller holds the slot's current ticket (enforced by the port's is-holder check); the LOCK INC/LOCK XADD realization is the port scope (ticket CEP-96).
    // CEP:COST: O(1); one bounds check and one increment.
    // CEP:EVIDENCE: cargo test -p civ-sync test_percpu_ceiling_and_state_machine.
    // CEP:SECURITY: TM-2: an out-of-range id touches nothing; a holder-less release cannot corrupt the slot's order.
    pub fn release(&mut self, cpu: u32) -> Result<(), SyncError> {
        let slot = self.slot_mut(cpu)?;
        if slot.now_serving == slot.next_ticket {
            return Err(SyncError::NotHeld);
        }
        slot.now_serving += 1;
        Ok(())
    }

    /// True when the indexed slot's lock is held.
    // CEP:WHAT: Reports whether the indexed slot is held.
    // CEP:WHY: The per-slot held/unheld classification for tests and lock debugging; refuses out-of-bounds ids like every indexed operation so the accessor cannot be used to probe beyond the array.
    // CEP:STATUS: complete
    // CEP:FAILURE: CpuIdOutOfRange for an out-of-bounds id; no slot touched.
    // CEP:ASSUMES: Invariant now_serving <= next_ticket holds per slot.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_percpu_ceiling_and_state_machine.
    // CEP:SECURITY: Reveals only the indexed slot's classification.
    pub fn is_locked(&self, cpu: u32) -> Result<bool, SyncError> {
        let slot = self.slot(cpu)?;
        Ok(slot.now_serving < slot.next_ticket)
    }

    /// The indexed slot's service counter.
    // CEP:WHAT: Returns the indexed slot's now_serving counter.
    // CEP:WHY: Fairness and holder observation (the holder's ticket equals now_serving while held); bounds-refused like every indexed operation.
    // CEP:STATUS: complete
    // CEP:FAILURE: CpuIdOutOfRange for an out-of-bounds id.
    // CEP:ASSUMES: Invariant now_serving <= next_ticket holds.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_percpu_ceiling_and_state_machine.
    // CEP:SECURITY: Reveals only the indexed slot's counter.
    pub fn now_serving(&self, cpu: u32) -> Result<u64, SyncError> {
        Ok(self.slot(cpu)?.now_serving)
    }

    /// The indexed slot's allocation counter.
    // CEP:WHAT: Returns the indexed slot's next_ticket counter.
    // CEP:WHY: Allocation observation (the next FIFO position); bounds-refused like every indexed operation.
    // CEP:STATUS: complete
    // CEP:FAILURE: CpuIdOutOfRange for an out-of-bounds id.
    // CEP:ASSUMES: Invariant now_serving <= next_ticket holds.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_percpu_ceiling_and_state_machine.
    // CEP:SECURITY: Reveals only the indexed slot's counter.
    pub fn next_ticket(&self, cpu: u32) -> Result<u64, SyncError> {
        Ok(self.slot(cpu)?.next_ticket)
    }

    /// The number of CPU slots (the backing length and the cpu-id
    /// bound).
    // CEP:WHAT: Returns the slot count (cpu-id bound).
    // CEP:WHY: Callers validating cpu ids against the system's CPU capacity need the bound; single-sourced from the backing.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: The backing length is fixed for the lock's lifetime.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_percpu_bounds_refusals_and_locality.
    // CEP:SECURITY: Reveals the capacity, not any slot's state.
    #[inline]
    pub const fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// The complete slot array (for state-identity comparisons in tests
    /// and proofs).
    // CEP:WHAT: Returns the complete slot array as a slice.
    // CEP:WHY: The locality property's byte-identity witness: tests snapshot the array, run an indexed operation, and compare every slot; a Copy snapshot would need a fixed-size type, so the slice keeps the witness total over any backing length.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one slice view.
    // CEP:EVIDENCE: cargo test -p civ-sync test_percpu_bounds_refusals_and_locality.
    // CEP:SECURITY: Read-only observation of the caller's own backing.
    #[inline]
    pub const fn slots(&self) -> &[PerCpuSlot] {
        self.slots
    }

    // CEP:WHAT: Bounds-checks a cpu id and returns the indexed slot reference.
    // CEP:WHY: Every indexed operation shares the id-bounds refusal (single-sourced, standards 23.6.1); the u32-to-usize cast is lossless on 64-bit targets (CEP:ASSUMES), so the check is exact over the whole u32 id space.
    // CEP:STATUS: complete
    // CEP:FAILURE: CpuIdOutOfRange for cpu >= slot_count; no slot touched.
    // CEP:ASSUMES: usize >= 32 bits (workspace targets are 64-bit).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_percpu_bounds_refusals_and_locality.
    fn slot(&self, cpu: u32) -> Result<&PerCpuSlot, SyncError> {
        let index = cpu as usize;
        if index >= self.slots.len() {
            return Err(SyncError::CpuIdOutOfRange);
        }
        Ok(&self.slots[index])
    }

    // CEP:WHAT: Bounds-checks a cpu id and returns the indexed mutable slot reference (the locality property's only mutation path).
    // CEP:WHY: acquire and release share the bounds refusal and the single indexed mutation site, so locality (only the indexed slot moves) is enforced by construction rather than by each caller's discipline.
    // CEP:STATUS: complete
    // CEP:FAILURE: CpuIdOutOfRange for cpu >= slot_count; no slot touched.
    // CEP:ASSUMES: usize >= 32 bits (workspace targets are 64-bit).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_percpu_bounds_refusals_and_locality.
    fn slot_mut(&mut self, cpu: u32) -> Result<&mut PerCpuSlot, SyncError> {
        let index = cpu as usize;
        if index >= self.slots.len() {
            return Err(SyncError::CpuIdOutOfRange);
        }
        Ok(&mut self.slots[index])
    }
}

#[cfg(test)]
mod tests {
    //! Unit test for the slot-allocation ceiling, reachable only through
    //! the private slot state (the same witness pattern rwlock.rs and
    //! rcu.rs use), because 2^64 acquires are outside any test budget and
    //! construction deliberately re-initializes untrusted backing. Not
    //! compiled into any non-test build.
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::{PerCpuLock, PerCpuSlot};
    use crate::error::SyncError;

    /// Slot count for the ceiling scenario.
    const CEILING_SLOTS: usize = 1;

    #[test]
    // CEP:WHAT: Places the single slot at the u64 allocation ceiling through the private state witness, then asserts acquire fails closed with TicketOverflow leaving the counter unchanged, while the neighboring service counter still releases.
    // CEP:WHY: Every documented error code needs a hitting test (standards 61.1); TicketOverflow is reachable in bounded time only through the state witness, so this unit test pins the refusal the percpu matrix references.
    // CEP:STATUS: complete
    // CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the test.
    // CEP:ASSUMES: Host test target; the ceiling is set directly because 2^64 acquires are outside any test budget and construction re-initializes untrusted backing.
    // CEP:COST: offline test execution; O(1) per operation.
    // CEP:EVIDENCE: cargo test -p civ-sync --lib test_percpu_slot_ceiling.
    fn test_percpu_slot_ceiling() {
        let mut backing = [PerCpuSlot::unused(); CEILING_SLOTS];
        let mut locks = PerCpuLock::new(&mut backing);
        locks.slots[0].next_ticket = u64::MAX;
        locks.slots[0].now_serving = u64::MAX - 1;
        assert_eq!(
            locks.acquire(0).unwrap_err(),
            SyncError::TicketOverflow,
            "the u64 ceiling refuses the next allocation"
        );
        assert_eq!(
            locks.next_ticket(0).expect("slot 0"),
            u64::MAX,
            "the refusal leaves the counter unchanged"
        );
        assert!(
            locks.is_locked(0).expect("slot 0"),
            "the held ticket below the ceiling is unaffected"
        );
        locks.release(0).expect("the held ticket still releases");
        assert_eq!(
            locks.now_serving(0).expect("slot 0"),
            u64::MAX,
            "the service counter advanced to the ceiling"
        );
    }
}
