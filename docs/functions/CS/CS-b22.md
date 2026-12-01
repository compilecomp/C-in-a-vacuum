# proof_ticket_mutual_exclusion_core

Function ID: CS-b22 (domain CS)

## Tier 1: Beginner

A Kani harness proving the ticket lock's core promise: after every operation of any (bounded) sequence of acquires and releases, the service counter never passes the allocation counter, both counters only move forward, each operation changes exactly one counter by exactly one, and at most one ticket is ever the holder.

## Tier 2: Silicon Reality

Bounded model check over 4 nondeterministically chosen operations per run; the harness tracks every issued ticket in a fixed array, asserts the issued values are pairwise distinct, and counts how many tracked tickets satisfy the holder condition (ticket value equal to now_serving while the lock is held), which must be at most one: mutual exclusion by equality against one monotonic counter. Exact-transition assertions (acquire issues the pre-increment counter, release advances the service counter by one, refusals change nothing) pin the linearization points; unwind 16 covers the 4-step operation loop and the nested distinctness scans. The u32 ceiling arm (TicketOverflow) is asserted on the refusal path but vacuous within the 4-operation bound (the counters start at zero and advance at most four times, so the run reports the assertion as satisfied without exercising it); the ceiling boundary itself is pinned by test_ticket_lock_overflow_boundary through the from_counters restoration path. Bounds and result status are registered in verification/proof-registry.json; the LOCK XADD realization those transitions map to is the kernel port's scope (ticket CEP-96).

## Silent Failure Checklist

1. Fallbacks: none; the harness is an independent witness, not reuse of the lock's own predicates.
2. Truncation: none; the tracked-ticket array exactly covers the 4-operation bound.
3. Wrapping: both counters are asserted non-decreasing and bounded by u32::MAX; a wrap or a counter overrun fails the run.
4. Error codes: assertion failures abort cargo kani with a counterexample; a bound escape surfaces as an unwind failure, never as a pass; the result is recorded only from an actual run (recorded central run 2026-12-01: VERIFIED, 0 failed checks; log verification/evidence/kani/).
