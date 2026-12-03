# carve_one

Function ID: MEM-a116 (domain MEM)

## Tier 1: Beginner

The front end's only geometry mutation (ticket CEP-106): splits the exact class region off the front of the remaining arena and metadata and constructs the class slab (no slab for a zero-capacity class), returning the slab plus the remaining slices so the per-class borrows can live in the front-end struct; the exact-sum validation of the caller makes the length checks retained defense.

## Tier 2: Silicon Reality

O(capacity) for the class slab's free-list build; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; a short remaining slice is a typed refusal (unreachable after the exact-sum gate).
2. Truncation: the split is the exact class region.
3. Wrapping: checked region products and domain conversions.
4. Error codes: BackingMismatch plus the SlabConfig and Slab::new propagation.
