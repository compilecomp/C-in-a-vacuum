# proof_la57_canonical_partition_exact

Function ID: MEM-b13 (domain MEM)

## Tier 1: Beginner

Kani proof harness: the 57-bit canonicality predicate is exact and total. For every symbolic u64, the classification equals an independent bit-by-bit reference that reads bits 57 through 63 and compares each against bit 56; no input panics; and every 48-bit canonical address is also 57-bit canonical, so the 5-level accepted set contains the 4-level set and the difference is exactly the PML5 index range.

## Tier 2: Silicon Reality

Symbolic execution over the full u64 address space with both predicates and the harness-local reference loop; unwind bound 40 covers the 7-position reference loop. Registered in verification/proof-registry.json as MEM-b13; result UNVERIFIED (registered; pending the central run). The property is the mechanical form of the crate's per-mode canonicality invariant: a 5-level space refuses exactly the 57-bit-noncanonical class, so the predicate's exactness is the boundary between accepted PML5 walks and typed refusals.

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact (assertions, not error propagation).
2. Truncation: the reference reads the sign-extension bits directly, so a mask defect fails the equality.
3. Wrapping: the full symbolic u64 space includes the upper-half patterns.
4. Error codes: the harness pins no error class (the predicate classifies; callers mint NonCanonical57).
