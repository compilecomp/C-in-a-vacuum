# proof_walk_geometry_both_modes

Function ID: MEM-b15 (domain MEM)

## Tier 1: Beginner

Kani proof harness: the walk geometry is exact at both level counts. For every symbolic u64 and both modes, the shift at every depth equals an independent expected table (PML5, PML4, PDPT, PD, PT positions per mode), every extracted slot is below the table size, the leaf-capable depths are exactly the PDPT and PD positions, the index count is four or five, and out-of-range depths clamp to the deepest shift; no input panics.

## Tier 2: Silicon Reality

Symbolic execution over the full u64 space with a symbolic mode; unwind bound 40 covers the five-depth loop. Registered in verification/proof-registry.json as MEM-b15; result UNVERIFIED (registered; pending the central run). The property is the bounded-indices invariant: every map, unmap, protect, query, split, and coalesce names its slots through this geometry, so a depth that resolved to the wrong table level would index outside the hierarchy the hardware walks.

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact (assertions, not error propagation).
2. Truncation: the expected tables are the architectural positions named in addr.rs, independent of the mode implementation.
3. Wrapping: slot extraction is masked, and the bound assertion is the no-overflow statement.
4. Error codes: the harness pins no error class (geometry, not classification).
