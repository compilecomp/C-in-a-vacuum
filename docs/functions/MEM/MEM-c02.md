# test_address_validation_matrix

Function ID: MEM-c02 (domain MEM)

## Tier 1: Beginner

Unit test: pins the canonical predicate at its four boundary addresses plus arbitrary bit patterns, the decomposition and recomposition exactness over five representative addresses, and every address- and flag-based refusal of the mapping operations at both granularities.

## Tier 2: Silicon Reality

The canonical boundary set is 0, the upper-half base, u64::MAX (all-ones tail), the bit-47-set upper-bits-clear address, and its off-by-one neighbors, which are exactly the cases where a tail mask written one bit short would misclassify. The decomposition is checked for index bounds below 512 and exact recomposition against the masked input. The refusal matrix walks the argument gates in order (NonCanonical, Unaligned, InvalidAddress, PaInPool, InvalidFlags) for map_4k, map_2m, and unmap_4k, including the 2 MiB-aligned pool address (the root PML4 frame base) for the large-page pool exclusion, and confirms legal pre-marked (accessed plus dirty) and transition mappings still map.

## Silent Failure Checklist

1. Fallbacks: n/a; test artifact.
2. Truncation: out-of-window physical addresses are asserted refused, never silently accepted.
3. Wrapping: u64::MAX and the upper-half base exercise the extreme ends of the address space.
4. Error codes: NonCanonical, Unaligned, InvalidAddress, PaInPool, InvalidFlags are pinned per operation.
