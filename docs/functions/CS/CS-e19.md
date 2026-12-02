# civ-block proof_flush_barrier_order

Function ID: CS-e19 (domain CS)

## Tier 1: Beginner

Machine-checked claim over a read, read, flush, write sequence with symbolic completion of the two pre-flush reads: the post-flush write is always refused with the typed barrier error and zero mutation while the flush is in flight, and the flush's own completion is accepted exactly when both earlier reads completed (refused with the typed barrier error and zero mutation otherwise), after which the post-flush write completes.

## Tier 2: Silicon Reality

Bounded model: four concrete requests over four-entry backings with two symbolic completion booleans; two barrier-refusal arms with full-state snapshot comparisons and an ordered acceptance arm with completion-count accounting; unwind bound twelve.

## Silent Failure Checklist

1. Fallbacks: none claimed; the acceptance iff is exact.
2. Truncation: not modeled here.
3. Wrapping: the sequence window is four entries, far inside the u64 wrap residual.
4. Error codes: BarrierViolation is pinned by exact equality in both directions with state-equality witnesses.
