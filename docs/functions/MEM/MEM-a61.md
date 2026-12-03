# AddressSpace::new_with_levels

Function ID: MEM-a61 (domain MEM)

## Tier 1: Beginner

Adopts a validated page-table arena as an address space of the paging mode you name: 4-level (the arena's root is the PML4, 48-bit canonicality) or 5-level LA57 (the root is the PML5, 57-bit canonicality, the whole extra range accepted). The mode parameter stands in for the CR4.LA57 detection; reading the register stays with the caller. Construction itself cannot fail because the arena already validated the backing.

## Tier 2: Silicon Reality

O(1): three field moves plus the ring initialization (16 slots). No allocation. The mode is fixed for the space's lifetime, so walk depth and canonicality width are invariants, not per-operation arguments; no operation can mix modes mid-hierarchy. The pending invalidation ring starts empty at generation zero. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; total over the closed mode type.
2. Truncation: none; the mode is a value, not a width.
3. Wrapping: none; the generation counter starts at zero.
4. Error codes: none; the mode's refusals (NonCanonical or NonCanonical57) surface at operation time, each classified by the mode fixed here.
