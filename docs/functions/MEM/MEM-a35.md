# AddressSpace::unmap_4k

Function ID: MEM-a35 (domain MEM)

## Tier 1: Beginner

Unmaps one 4 KiB page and returns the exact (physical address, flags) it had. Exactly one invalidation event is queued before the entry is cleared; if the ring is full the unmap aborts with a typed error and mutates nothing. Newly empty intermediate tables are released upward, so the arena returns to its pre-mapping baseline when the last page under a branch goes away.

## Tier 2: Silicon Reality

O(4) walk levels with O(1) work per level, one O(1) leaf clear, then at worst three occupancy scans and scrubs of 512 entries each (PT, PD, PDPT release decisions, bottom-up) for a total worst case O(3 * 512). The enqueue-before-mutation ordering is the fail-closed invalidation contract: a full ring aborts before any entry changes, so a completed unmap always carries its queued event. Release decisions count nonzero slots, so transition entries keep their table alive exactly like present ones.

## Silent Failure Checklist

1. Fallbacks: none; absent levels and the leaf are classified NotMapped, never silently treated as unmapped.
2. Truncation: the returned pair is the decoded leaf, exact by the codec's round-trip property.
3. Wrapping: release chain is bounded by the three walk levels above the leaf; the root is never released.
4. Error codes: NonCanonical, Unaligned, NotMapped, GranularityMismatch (a 2 MiB leaf covers the address), InvalidEntry, TlbFull (aborts before mutation).
