# DmaWindow::contains

Function ID: MEM-a89 (domain MEM)

## Tier 1: Beginner

Reports whether one device address lies inside a window record. The extent is computed with checked arithmetic, so the predicate is total over every base, length, and address a caller can construct: an overflowing record contains nothing, the fail-closed answer. Registry-inserted records never overflow because the grant validated the extent first.

## Tier 2: Silicon Reality

O(1): one checked add and two comparisons. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the overflowing arm answers false.
2. Truncation: none.
3. Wrapping: the extent uses checked_add, so a wrap cannot alias the whole space.
4. Error codes: none; total predicate.
