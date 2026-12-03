# AddressSpace::coalesce_pages_1g

Function ID: MEM-a74 (domain MEM)

## Tier 1: Beginner

Promotes 512 uniform 2 MiB leaves into one 1 GiB leaf and returns the minted leaf's physical address and flags. The range must be exactly 512 occupied page-directory slots holding 2 MiB leaves with identical flags and a physically contiguous 2 MiB-strided run whose base is 1 GiB-aligned; anything else, including finer mappings under part of the range, is a typed refusal with no partial coalesce. One Coalesce invalidation is queued before the single store; the folded page directory is released and scrubbed.

## Tier 2: Silicon Reality

O(index_count - 3) read-only walk levels, one O(512) uniformity scan, O(1) enqueue, leaf store, and scrubbed release. Uniformity is exact flag equality over the decoded entries, so a single differing permission bit refuses the fold; the 2 MiB-strided contiguity check is the proof that the 1 GiB leaf translates precisely what the 512 leaves did. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; refusals and the TlbFull abort are byte-identical and enqueue nothing.
2. Truncation: the minted leaf is encoded while still read-only; a misaligned base is refused.
3. Wrapping: the expected-address arithmetic is checked; overflow or drift is a typed refusal.
4. Error codes: NonCanonical or NonCanonical57, Unaligned, NotMapped, GranularityMismatch, InvalidEntry, NotCoalescible (a non-2 MiB child, differing flags, a non-contiguous or misaligned run), TlbFull.
