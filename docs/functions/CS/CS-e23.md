# civ-vfs proof_fd_generation_isolation

Function ID: CS-e23 (domain CS)

## Tier 1: Beginner

Machine-checked claim over the complete 64-bit handle space against a fresh table with one live descriptor: any presented handle either is the exact live handle value (and closing it makes it immediately stale) or fails closed as forged or stale with the table state byte-identical to the before-state; afterwards the live handle closes, the slot's generation advances, the reopened slot mints the advanced generation, the pre-close handle stays stale, and the new handle resolves to the exact node.

## Tier 2: Silicon Reality

Bounded model: one live descriptor on a symbolic node index, the shipped table capacity, and the full symbolic u64 handle space; the state witness is a full-table copy compared on rejection; unwind bound 40. Proof-time only, cfg-gated.

## Silent Failure Checklist

1. Fallbacks: none claimed; the close-or-reject dichotomy is exhaustive over the handle space.
2. Truncation: not exercised here (the full u64 space is modeled).
3. Wrapping: the u16 generation wrap residual is outside the model (recorded residual).
4. Error codes: FdForged, FdStale pinned by the declared-set assertion; the mutation-free property by state equality.
