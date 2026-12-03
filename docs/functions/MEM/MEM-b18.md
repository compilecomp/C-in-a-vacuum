# proof_split_leaf_1g_neutral

Function ID: MEM-b18 (domain MEM)

## Tier 1: Beginner

Kani proof harness: the 1 GiB split is neutral. After mapping a symbolic 1 GiB leaf and splitting it, the covering queries at the base, first, middle, and last 2 MiB boundaries equal an independent 2 MiB stride oracle with the leaf's permissions and the PS bit kept set at the page-directory level; the accounting gains exactly one fresh table; exactly one Split event naming the base is drained in FIFO order.

## Tier 2: Silicon Reality

Symbolic execution over a four-table arena with a symbolic canonical 1 GiB-aligned va, in-window above-pool 1 GiB-aligned pa, and validated flags; unwind bound 2100 covers the 512-entry fill. Registered in verification/proof-registry.json as MEM-b18; result UNVERIFIED (registered; pending the central run). The oracle is computed independently in the harness; the property is the 1 GiB class of the crate's split-neutrality invariant (no reachability granted or hidden).

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact (assertions, not error propagation).
2. Truncation: the oracle strides by the exact 2 MiB frame constant.
3. Wrapping: the alignment assumptions keep the harness-side additions inside u64.
4. Error codes: the harness pins the Split event kind and the FIFO position.
