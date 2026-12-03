# DeviceSpace::unmap_iova

Function ID: MEM-a82 (domain MEM)

## Tier 1: Beginner

Unmaps one 4 KiB device page and returns its exact physical address and permissions. Exactly one DmaUnmapped event is queued on the device ring before the entry is cleared; a full ring aborts with a typed error and mutates nothing. An address a DMA window covers is a granularity refusal, because the window is the coarser grant class and must be revoked as a whole. Newly empty intermediate tables are released upward exactly like the CPU unmap paths.

## Tier 2: Silicon Reality

O(index_count) walk plus O(levels * 512) worst-case occupancy scans and scrubs for the released intermediates; O(1) leaf clear. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; an absent mapping is a typed NotMapped.
2. Truncation: none; the returned record is the exact decoded mapping.
3. Wrapping: none on the read path.
4. Error codes: NonCanonical, Unaligned, GranularityMismatch, NotMapped, InvalidEntry, IotlbFull (before any mutation).
