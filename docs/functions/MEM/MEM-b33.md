# proof_translate_covering_leaf_offset

Function ID: MEM-b33 (domain MEM)

## Tier 1: Beginner

Kani harness proving the covering-leaf offset contract of device translate: a symbolic in-page offset of a mapped device page translates to the page's base physical address and its permissions. The answer is the leaf, not the offset-adjusted address, matching the CPU-side contract exactly.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; four-table arena, one granted symbolic page, symbolic offset below the page size; unwind 2100; UNVERIFIED until the central run. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the answer is exact.
2. Truncation: none; the base is the codec's exact record.
3. Wrapping: the offset is bounded below the page size.
4. Error codes: none in the granted interior; NotMapped outside grants.
