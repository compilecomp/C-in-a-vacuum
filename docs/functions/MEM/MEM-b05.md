# proof_unmap_queues_exactly_one_invalidation

Function ID: MEM-b05 (domain MEM)

## Tier 1: Beginner

Kani proof harness: after a successful unmap or protect exactly one pending event exists for the affected address, a failed unmap enqueues nothing, and drains are FIFO with exactly one generation bump per non-empty drain.

## Tier 2: Silicon Reality

Bounded model: four-table arena, one mapped symbolic page plus a symbolic absent page constrained to a different PT slot, symbolic replacement flags; unwind bound 2100. The absent-page arm exercises the failed-operation path, so the harness observes both directions of the invariant: no completed mutation without its event, and no event without a mutation. Registered in verification/proof-registry.json as MEM-b05; result RUN RESOURCE-LIMITED (recorded central run 2026-12-01: harness attempted, solver budget exceeded; property NOT established and NOT claimed; rerun on a larger runner to discharge).

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact.
2. Truncation: n/a; event accounting.
3. Wrapping: the generation counter is asserted at exact values after each drain.
4. Error codes: the failed-unmap arm pins NotMapped with a zero pending count.
