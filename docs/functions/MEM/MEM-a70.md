# AddressSpace::unmap_1g

Function ID: MEM-a70 (domain MEM)

## Tier 1: Beginner

Unmaps one 1 GiB huge page and returns its old physical address and flags. The address must be canonical and 1 GiB-aligned, and the covering leaf must be a 1 GiB page; finer mappings or a transition entry under the range are a typed granularity refusal, not a cascade. Exactly one invalidation event with the HugePage reason is queued before the entry is cleared, and a full ring aborts without mutating anything.

## Tier 2: Silicon Reality

O(index_count - 3) walk levels plus O(levels * 512) worst-case release scans and scrubs as now-empty intermediates return to the arena upward along the recorded chain (the root is never released). A 1 GiB leaf covers every 2 MiB and 4 KiB translation in its range, so the queued event carries the flush width the shootdown path needs. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; refusals and the TlbFull abort leave byte-identical state.
2. Truncation: the returned pair is the decoded entry, exactly what map_1g wrote.
3. Wrapping: slot indices are shift-masked; the chain record is bounded by the mode's depth.
4. Error codes: NonCanonical or NonCanonical57, Unaligned, NotMapped, GranularityMismatch, InvalidEntry, TlbFull.
