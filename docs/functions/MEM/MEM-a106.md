# LargeObjectRegistry::fragmentation_frames

Function ID: MEM-a106 (domain MEM)

## Tier 1: Beginner

The external-fragmentation metric of the large-object registry (ticket CEP-104): free frames minus the largest free run, the count of frames stranded across multiple runs; a request larger than the largest run but smaller than the free total fails LargeBackingExhausted, and this metric names exactly those stranded frames.

## Tier 2: Silicon Reality

O(regions) via the free-frames and largest-run scans; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the value is the exact difference.
2. Truncation: none; the run scan visits every region.
3. Wrapping: the subtraction is bounded by the partition invariant (the largest run is a subset of the free frames); the constituent scans use checked additions.
4. Error codes: propagates the free-frames Overflow refusal.
