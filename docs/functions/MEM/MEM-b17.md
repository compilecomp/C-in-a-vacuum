# proof_split_leaf_2m_neutral

Function ID: MEM-b17 (domain MEM)

## Tier 1: Beginner

Kani proof harness: the 2 MiB split is neutral. After mapping a symbolic 2 MiB leaf and splitting it, the covering queries at the base, first, middle, and last children equal an independent stride oracle (base plus index times 4 KiB) with the leaf's permissions and the PS placement moved to the page-table level; the accounting gains exactly one fresh table; exactly one Split event naming the base is drained in FIFO order.

## Tier 2: Silicon Reality

Symbolic execution over a four-table arena (2048 words) with a symbolic canonical 2 MiB-aligned va, in-window above-pool 2 MiB-aligned pa, and validated flags; unwind bound 2100 covers the arena-construction pass and the 512-entry fill. Registered in verification/proof-registry.json as MEM-b17; result UNVERIFIED (registered; pending the central run). The oracle is computed in the harness and shares no code with the split engine, so the equivalence is an independent check of the crate's split-neutrality invariant.

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact (assertions, not error propagation).
2. Truncation: the oracle strides by the exact 4 KiB frame constant, so frame drift fails the equality.
3. Wrapping: the alignment assumptions keep the harness-side additions inside u64.
4. Error codes: the harness pins the Split event kind and the FIFO position.
