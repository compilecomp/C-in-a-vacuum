# proof_slab_geometry_boundaries

Function ID: MEM-b39 (domain MEM)

## Tier 1: Beginner

Kani harness pinning the widened slab geometry boundaries (ticket CEP-106's all-classes-slab-backed widening): symbolic object sizes at the 8-byte floor edge and the 2048-byte ceiling edge validate exactly at the boundary and refuse one step past it, over symbolic slice lengths within the bound arena.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; capacity one with symbolic object size in 0..=24 and 2040..=2056 and symbolic use lengths within a 2056-byte arena; RUN RESOURCE-LIMITED on the recorded 2026-12-03 attempt (CBMC 6.11.0 out of memory during the solving phase; log in verification/evidence/kani/), an honest non-claim, never a pass; the widened-geometry boundary matrix test_config_validation_matrix pins the same edges on the host. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the boundary is asserted both ways.
2. Truncation: the edge windows are eight bytes wide around each boundary.
3. Wrapping: the geometry products are checked.
4. Error codes: InvalidArgument and BackingMismatch on the refusal arms.
