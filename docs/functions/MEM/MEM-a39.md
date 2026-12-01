# AddressSpace::unmap_2m

Function ID: MEM-a39 (domain MEM)

## Tier 1: Beginner

Unmaps one 2 MiB large page and returns the exact (physical address, flags) it had. Exactly one invalidation event with the LargePage reason is queued before the entry is cleared (a 2 MiB leaf covers 512 4 KiB TLB entries, so the shootdown needs the range-wide reason); a full ring aborts with a typed error and mutates nothing. Newly empty intermediates are released upward.

## Tier 2: Silicon Reality

O(2) walk levels, one O(1) leaf clear, then at worst two occupancy scans and scrubs of 512 entries each (PD, then PDPT release decisions) for a worst case O(2 * 512). The covering slot must be a PS leaf: 4 KiB mappings (or a transition entry) under the address are a typed GranularityMismatch rather than a cascade, because demoting a populated range is out of scope (ticket CEP-100). The enqueue-before-mutation ordering is the same fail-closed contract as the 4 KiB unmap.

## Silent Failure Checklist

1. Fallbacks: none; absent levels and the leaf are classified NotMapped.
2. Truncation: the returned pair is the decoded leaf, exact by the codec round-trip.
3. Wrapping: the release chain is bounded by the two levels above the leaf.
4. Error codes: NonCanonical, Unaligned, NotMapped, GranularityMismatch, InvalidEntry, TlbFull (aborts before mutation).
