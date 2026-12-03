# proof_membership_map_consistency

Function ID: CS-b54 (domain CS)

## Tier 1: Beginner

A Kani harness proving that the scheduler's tid-keyed membership map never disagrees with the rings: after any bounded queue operation, every member the map knows lives in the ring its level word names, the map's occupancy count equals the runnable counter, and the map answers membership exactly as a full ring scan does.

## Tier 2: Silicon Reality

Bounded model check over the shipped 16-level geometry with ONE symbolic selection over six fully concrete operation arms (enqueue member 0..2 at levels 0..2, dequeue, demote member 0 or 1) and concrete probe identifiers including the legal identifier 0; unwind 40 covers the 32-word bitmap walk and the 16-level occupancy scan. Verified on the recording environment (2 vCPU, 4 GiB, 34 s); evidence in verification/evidence/kani/civ-sched-proof_membership_map_consistency.log. Composed multi-step selections and any symbolic probe or arm identifier unwind every probe sequence to the full 2048-slot table length and are the declared resource-limited variants (recorded honestly, never claimed).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the model bound is declared in the registry entry.
3. Wrapping: none (the map uses masked indices over the power-of-two table; no arithmetic wraps observable here).
4. Error codes: a broken precondition panics the harness; a property violation aborts cargo kani with a counterexample.
