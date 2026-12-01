# AddressSpace::protect

Function ID: MEM-a36 (domain MEM)

## Tier 1: Beginner

Replaces the permission bits of the covering leaf (4 KiB or 2 MiB) and returns the old flags. The leaf's physical address and granularity are preserved: only the permission bits change, and the PS bit is kept from the old entry so a 2 MiB leaf stays a 2 MiB leaf. Exactly one invalidation event is queued before the rewrite.

## Tier 2: Silicon Reality

O(4) walk levels plus one O(1) entry rewrite; no allocation. The covering-leaf locator sees both granularities through one path, so the 4 KiB and 2 MiB cases cannot diverge between operations. Protecting a 2 MiB page requires a 2 MiB-aligned address (the operation names the whole leaf); naming an interior 4 KiB page of a 2 MiB leaf is a typed GranularityMismatch. The replacement flags pass the same validation gate as mapping (large_page refused in the argument, dirty-without-accessed refused), then the old entry's large_page bit is copied onto the replacement before encoding, which is what keeps the granularity structural. A full ring aborts before the rewrite.

## Silent Failure Checklist

1. Fallbacks: none; refused inputs leave the leaf byte-identical.
2. Truncation: the physical address is re-encoded from the decoded leaf, exact by the codec round-trip.
3. Wrapping: no arithmetic beyond the walk's masked indices.
4. Error codes: the map_4k argument classifications; NotMapped; GranularityMismatch; InvalidEntry; TlbFull (aborts before mutation).
