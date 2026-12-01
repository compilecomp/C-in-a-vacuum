# proof_double_map_is_transactional

Function ID: MEM-b04 (domain MEM)

## Tier 1: Beginner

Kani proof harness: mapping over a present entry fails with DoubleMap and every one of the 2048 backing words is unchanged by the refused call.

## Tier 2: Silicon Reality

Bounded model: four-table arena, one mapped symbolic page, a symbolic second physical address and flag set for the refused attempt; unwind bound 2100 covers the arena zeroing pass and the whole-word comparison loop. The word-by-word comparison is the strongest form of the transactionality property: it observes the entire reachable state, not just the accounting counters. Registered in verification/proof-registry.json as MEM-b04; result RUN RESOURCE-LIMITED (recorded central run 2026-12-01: harness attempted, solver budget exceeded; property NOT established and NOT claimed; rerun on a larger runner to discharge).

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact.
2. Truncation: n/a; state comparison, not data conversion.
3. Wrapping: n/a inside the fixed arena.
4. Error codes: the harness pins DoubleMap as the classification of the refused remap.
