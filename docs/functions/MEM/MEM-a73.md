# AddressSpace::coalesce_pages_2m

Function ID: MEM-a73 (domain MEM)

## Tier 1: Beginner

Promotes 512 uniform 4 KiB mappings into one 2 MiB leaf and returns the minted leaf's physical address and flags. The range must be exactly 512 occupied slots whose entries decode to identical flags and a physically contiguous 4 KiB-strided run whose base is 2 MiB-aligned; anything else is a typed refusal with no partial coalesce. Exactly one Coalesce invalidation is queued before the single store that replaces the child-table pointer with the leaf, and the folded table is released and scrubbed.

## Tier 2: Silicon Reality

O(index_count - 2) read-only walk levels, one O(512) uniformity scan, O(1) enqueue, leaf store, and scrubbed release. The precondition is exactly the neutrality condition: a leaf over the range translates and permits precisely what the 512 mappings did, so the promotion grants no reachability the range did not have. Occupancy is a nonzero raw value, so a dormant (not-present) child refuses the fold exactly like a live one unless the whole range is uniformly dormant. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; refusals and the TlbFull abort leave byte-identical state and queue nothing.
2. Truncation: the minted leaf is encoded through the shared codec while still read-only; a misaligned base is refused.
3. Wrapping: the expected-address arithmetic is checked; a non-contiguous run is a typed refusal.
4. Error codes: NonCanonical or NonCanonical57, Unaligned, NotMapped, GranularityMismatch (the slot already holds a leaf), InvalidEntry (a PS bit at the page-table level, a not-present intermediate), NotCoalescible (every content violation), TlbFull.
