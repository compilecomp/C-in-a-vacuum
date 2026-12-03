# LargeObjectRegistry::new

Function ID: MEM-a100 (domain MEM)

## Tier 1: Beginner

Constructs the frame-backed large-object registry over one caller-provided arena and region-metadata slice: the arena must be an exact multiple of the 4 KiB frame size and the region count an exact multiple of two (live and free list heads), every length is validated before any write, and the initial state is one free run covering the whole arena (ticket CEP-104).

## Tier 2: Silicon Reality

O(regions) validation and free-run build over the caller arena; host test target; offline. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; a mismatched or misaligned geometry is a typed refusal before any write.
2. Truncation: none; the arena length is an exact frame multiple or the construction fails.
3. Wrapping: frame and run arithmetic is checked; the frame total is bounded by the arena length.
4. Error codes: the typed HeapError taxonomy (InvalidArgument, BackingMismatch, Overflow, LargeRegistryFull).
