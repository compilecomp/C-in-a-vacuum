# proof_arena_accounting_invariant

Function ID: MEM-b06 (domain MEM)

## Tier 1: Beginner

Kani proof harness: across a bounded two-page sequence (map, map, unmap, unmap) over two pages sharing one page table, allocated plus free equals the total after every operation, the unmaps return the exact mappings, the accounting returns to baseline, and the FIFO drain carries both events in order.

## Tier 2: Silicon Reality

Bounded model: four-table arena, two symbolic 4 KiB pages constrained to share one PT (bits 21 and up equal) and differ in page number, so the first unmap exercises the one-leaf-left branch of empty-intermediate release that the single-page harness cannot reach; unwind bound 2100 covers the release and occupancy loops. Registered in verification/proof-registry.json as MEM-b06; result RUN RESOURCE-LIMITED (recorded central run 2026-12-01: harness attempted, solver budget exceeded; property NOT established and NOT claimed; rerun on a larger runner to discharge). Unbounded sequences, multiprocessor interleavings, and arenas beyond four tables are the declared FV-1 gap, mitigated by runtime checked arithmetic and the adversarial integration matrix.

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact.
2. Truncation: the exact mapping returns pin the codec round-trip through the operations.
3. Wrapping: the accounting sum is asserted against the fixed table total after every operation.
4. Error codes: n/a; the harness asserts the Ok paths.
