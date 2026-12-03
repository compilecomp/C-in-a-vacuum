# LargeObjectRegistry::alloc

Function ID: MEM-a101 (domain MEM)

## Tier 1: Beginner

The large-object allocation path (ticket CEP-104): refuses classable requests (they belong to the per-class slabs), computes the frame count for oversized requests with checked arithmetic, carves the exact-fit free run when one exists (no split, no fragmentation growth) or splits the first large-enough run at its head, stamps the region live with its generation, and returns the opaque LargeHandle.

## Tier 2: Silicon Reality

O(regions) scan with exact-fit preference; allocation-free; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; RequestTooSmall routes classable requests back to the slabs instead of silently serving them.
2. Truncation: none; the request's frame count is the exact ceiling division.
3. Wrapping: checked arithmetic on every frame-count and run-length computation.
4. Error codes: RequestTooSmall, LargeBackingExhausted, LargeRegistryFull, Overflow, and the handle taxonomy at use.
