# LargeObjectRegistry::region_mut

Function ID: MEM-a103 (domain MEM)

## Tier 1: Beginner

Resolves a validated live large handle to its region's exclusive byte range (ticket CEP-104): the region bounds and generation are revalidated on every access, so a stale handle from any previous epoch of the region can never reach the object bytes.

## Tier 2: Silicon Reality

O(1) validation plus one slice split; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the region is exactly the allocated run.
2. Truncation: none; the slice bounds are the run's exact frame extent.
3. Wrapping: the frame extent is bounded by the arena length.
4. Error codes: InvalidSlot, SlotNotLive, StaleHandle (the use-after-free discharge).
