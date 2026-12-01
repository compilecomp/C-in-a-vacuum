# proof_priority_dominance

Function ID: CS-b18 (domain CS)

## Tier 1: Beginner

A Kani harness proving the queue never lets a lower-priority level run while a higher-priority level still has waiting threads, for any queue state built from a bounded number of symbolic enqueues.

## Tier 2: Silicon Reality

Bounded model: 3 enqueues at symbolic u8 levels with symbolic u64 identifiers; on this sparse queue (3 threads against a per-level capacity of 64) every enqueue rejection is asserted to be exactly the range or duplicate class. The full drain is then asserted to return the exact enqueued multiset with a non-decreasing shadow level sequence, which is equivalent to strict-priority service. Unwind 24 covers the 16-level scans and the 3-step drain. Result: RUN RESOURCE-LIMITED in the recorded central run 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB; the equation size of the fixed 16x64 geometry exceeds the solver budget; the property is NOT established by that run and is not claimed; rerun on a larger runner to discharge).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the shadow level map is indexed by exact u64 identifiers.
3. Wrapping: none in the harness logic; the queue arithmetic is modulo-reduced and saturating.
4. Error codes: the rejection-class assertion pins the typed error taxonomy (LevelOutOfRange, DuplicateThread); harness panics mark broken preconditions.
