# proof_construction_fail_closed

Function ID: MEM-b11 (domain MEM)

## Tier 1: Beginner

A Kani harness proving slab construction accepts exactly the structurally valid configurations and rejects everything else without panicking or writing.

## Tier 2: Silicon Reality

Bounded model check over a symbolic object size (at most 520, covering the 512 boundary and misaligned neighbors), a symbolic capacity (at most 2), symbolic backing and metadata use lengths, and a sentinel byte proving rejected constructions write nothing. The expected-outcome predicate is computed independently in the harness and compared with the construction result, so the Ok set is exactly the valid set. Unwind 16. The 64-bit-unreachable Overflow arm is the declared refinement gap, covered by checked arithmetic in the source.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: the expected predicate multiplies the bounded symbolic values directly; the implementation under test uses checked u64 widening.
3. Wrapping: overflow-shaped configurations are asserted to classify, never to wrap.
4. Error codes: InvalidArgument, Overflow, BackingMismatch partition the rejection space; the sentinel check pins the no-write property.
