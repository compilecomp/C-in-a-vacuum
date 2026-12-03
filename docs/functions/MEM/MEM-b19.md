# proof_split_coalesce_roundtrip_neutral

Function ID: MEM-b19 (domain MEM)

## Tier 1: Beginner

Kani proof harness: the 2 MiB demotion and promotion pair is an identity. After map_2m, split_leaf_2m, and coalesce_pages_2m over a symbolic leaf, the coalesce returns the exact original (pa, flags), the covering query equals the pre-split answer, the accounting returns to the post-map value with allocated plus free equal to the total, and the two events drain in FIFO order as one Split then one Coalesce naming the same base.

## Tier 2: Silicon Reality

Symbolic execution over a four-table arena with symbolic canonical aligned va, in-window above-pool pa, and validated flags; unwind bound 2100 covers both engines' 512-entry loops. Registered in verification/proof-registry.json as MEM-b19; result UNVERIFIED (registered; pending the central run). The round trip is the strongest bounded form of the neutrality pair: what one operation unmakes, the other must remake exactly, including the table accounting.

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact (assertions, not error propagation).
2. Truncation: the exact (pa, flags) equality is the statement that no field drifted.
3. Wrapping: the accounting totals are asserted against the arena size.
4. Error codes: the harness pins the Split then Coalesce FIFO order.
