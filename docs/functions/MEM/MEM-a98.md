# AddressSpace::resolve_unmap_target

Function ID: MEM-a98 (domain MEM)

## Tier 1: Beginner

The read-only unmap-target resolution walk: descends to the target depth without mutating, records the (parent, slot) chain it passed through, classifies the covering entry's granularity against the target's, and returns the leaf's location and decoded mapping. Shared by every CPU unmap path and the device unmap path, so each surface only owns its own invalidation-ring enqueue between this step and the clear step.

## Tier 2: Silicon Reality

O(target_depth) decodes, read-only; O(levels) chain records. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; absence is the typed NotMapped from the resolution step, never a default table.
2. Truncation: none; the decoded mapping is the codec's exact record.
3. Wrapping: the release walk's indices are bounded by the arena's table bound.
4. Error codes: the resolution step forwards NotMapped, GranularityMismatch, InvalidEntry, and ReservedFlags; the clear step is infallible for a resolved chain.
