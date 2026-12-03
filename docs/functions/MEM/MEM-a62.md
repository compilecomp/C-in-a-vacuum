# AddressSpace::levels

Function ID: MEM-a62 (domain MEM)

## Tier 1: Beginner

Returns the paging mode this space walks. Callers use it to observe which canonicality rule and which walk depth apply before choosing addresses or interpreting refusals. It is a read-only copy with no failure path.

## Tier 2: Silicon Reality

O(1) copy of a two-variant enum; no allocation, no locks. The value was fixed at construction (new_with_levels), so the accessor cannot observe a mode change; CR4.LA57 toggling with live tables is outside the model. Tests and harnesses pair it with from_la57 to pin the mode round trip. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; total accessor.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: none; read-only observation.
