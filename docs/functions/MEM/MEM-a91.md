# DeviceSpace::unmap_dma_window

Function ID: MEM-a91 (domain MEM)

## Tier 1: Beginner

Revokes one granted DMA window and returns the exact granted record. The base must name the grant exactly (an interior base or unknown base is a typed absence refusal). Exactly one DmaWindowRevoked event naming the base is queued before the registry entry is removed; a full ring aborts with a typed error and the window stays granted. After the revocation the interior fails closed on translate exactly like never-granted space.

## Tier 2: Silicon Reality

O(windows) registry search plus O(1) removal and enqueue. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the absent window is a typed refusal.
2. Truncation: none; the returned record is the exact grant.
3. Wrapping: none on this path.
4. Error codes: NonCanonical, Unaligned, DmaWindowAbsent, IotlbFull (before any mutation).
