# proof_exact_exhaustion_and_reuse

Function ID: MEM-b08 (domain MEM)

## Tier 1: Beginner

A Kani harness proving allocation exhausts exactly at capacity, freeing any live handle re-enables exactly one allocation, and the reuse returns the exact freed slot with the advanced generation.

## Tier 2: Silicon Reality

Bounded model check over a 4-slot slab: the fill loop asserts distinct slots and exact counters at every step, exhaustion is asserted twice (after fill and after the reuse), and a symbolic pick over the four live handles exercises every free-then-alloc pair. Unwind 16. Pins CIV-REQ-006 exact accounting and the reuse identity that the LIFO contract promises.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none; the bound is the 4-slot model.
3. Wrapping: the generation comparison uses the pre-free generation plus one, well inside u32.
4. Error codes: Exhausted is asserted as the only legal failure at the two boundaries; any other outcome panics the harness.
