# PageLevels::index_count

Function ID: MEM-a60 (domain MEM)

## Tier 1: Beginner

Reports how many table-index levels the mode walks: four for 4-level paging (PML4, PDPT, PD, PT) and five for LA57 (a PML5 above the same four). Walks, tests, and proofs use it instead of scattered literals so the depth is a property of the mode. It is a plain read with no failure path.

## Tier 2: Silicon Reality

O(1) match selection; no allocation. The count is the walk-depth bound behind the fixed-size rollback record (four fresh-table slots) and the walk-chain record (five sites), so both records are sized by construction for the deepest mode. Mapping operations derive their target depth from it (index_count minus one for 4 KiB, minus two for 2 MiB, minus three for 1 GiB), which is what keeps the three leaf classes on the same levels in both modes. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; total over both variants.
2. Truncation: none; the value is 4 or 5 by construction.
3. Wrapping: none; no arithmetic.
4. Error codes: none; an accessor.
