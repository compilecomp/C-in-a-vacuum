# test_large_epoch_monotonicity

Function ID: MEM-c38 (domain MEM)

## Tier 1: Beginner

Epoch monotonicity matrix (ticket CEP-156): an entry's live-epoch generations are strictly increasing across every recycling path — the predecessor-absorb retirement preserves the entry's advanced generation, the split remainder inherits the recycled entry's generation (never zero), the exact-fit allocation over a recycled remainder stamps the preserved generation and refuses the absorbed epoch's stale handle, a four-epoch monotone sequence over one surviving entry advances one per free with every prior-epoch handle refused, and the survivor path continues from the advanced generation.

## Tier 2: Silicon Reality

Host test target; offline; recycling-path-dominant distribution over the 4-frame, 4-entry geometry; results in verification/evidence/test-run.log. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every stale presentation is a typed refusal.
2. Truncation: none; the generation comparisons are exact.
3. Wrapping: the u32 wrap corner is the documented TM-3 residual, not host-reachable.
4. Error codes: StaleHandle on every prior-epoch presentation, SlotNotLive for double frees.
