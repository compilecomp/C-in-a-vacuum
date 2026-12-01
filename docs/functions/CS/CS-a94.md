# IrqTable::register

Function ID: CS-a94 (domain CS)

## Tier 1: Beginner

Registers one interrupt line: claims a vector (the configuration's named vector or the lowest free one), validates the handler token and affinity mask, populates a free slot, and returns its generational identifier. Every refusal releases the claimed vector so the table and the vector space are unchanged.

## Tier 2: Silicon Reality

Claim-then-validate-then-pop with one revert unwind point: a leaked claim would silently starve the shared vector space MSI/MSI-X sources draw from, so the refuse path frees the just-claimed vector before returning the original error. The identifier packs the slot index with the slot's generation, mirroring the proven civ-proc identifier contract. Exhaustion classes are single-sourced: VectorReserved, VectorInUse, VectorExhausted, InvalidArgument, TableFull.

## Silent Failure Checklist

1. Fallbacks: none; a failed registration leaves the table, the ring, and the bitmap byte-identical.
2. Truncation: slot counts are bounded by the u32 identifier ceiling validated at construction.
3. Wrapping: generation arithmetic advances only on unregister and is recorded as wrapping at 2^32 (the declared residual).
4. Error codes: typed refusals only; the revert path surfaces the allocator's own failure if the release itself fails.
