# test_quantum_boundary_decisions

Function ID: CS-c50 (domain CS)

## Tier 1: Beginner

A test that the tick judge keeps every slice below the quantum, preempts exactly at the quantum and above, preempts on any invalid level, and answers identically when asked twice.

## Tier 2: Silicon Reality

Boundary pins: consumed 0 and QUANTUM-1 keep; consumed QUANTUM and QUANTUM+1 preempt; a bottom-level thread keeps below the quantum; level 16 preempts at consumed 0 and below-quantum and level 255 at the quantum (fail closed); the replay assertion pins purity. A sweep then walks every consumed value from 0 to QUANTUM-1 asserting Keep and asserts PreemptToNext at QUANTUM, so the boundary is exact, not off by one. This is the concrete complement of Kani harness CS-b21.

## Silent Failure Checklist

1. Fallbacks: none; every decision is asserted against both variants.
2. Truncation: none; the consumed count is compared as u16.
3. Wrapping: the sweep counter increments to QUANTUM (4) inside u16; no wrap.
4. Error codes: none; the decision function has no error channel; the fail-closed arm is asserted as behavior.
