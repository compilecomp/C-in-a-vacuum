# test_split_matrix

Function ID: MEM-c16 (domain MEM)

## Tier 1: Beginner

Unit and property test: the adversarial matrix of huge-page demotion. It covers the 2 MiB and 1 GiB neutrality oracles (queries at the first, middle, and last children must equal the stride-derived physical addresses with the leaf's permissions and the PS placement moved), the chained 1 GiB then 2 MiB demotion down to 4 KiB, the argument and granularity and absence refusals, the arena-exhaustion and ring-full aborts with byte-identical state and no queued event, the not-present transition leaf, and the accounting and event discipline of every success.

## Tier 2: Silicon Reality

The exhaustion family uses a 3-table arena where the 2 MiB map consumes every free table, so the split's child allocation must abort; the ring-full family fills all 16 slots through real unmaps and proves the abort plus the success after a drain. The transition family proves a not-present leaf splits exactly like a present one and its children unmap normally. Whole-backing snapshots guard every refusal. Happy-path content is the neutrality oracle and the round trip, under the reality-curve budget.

## Silent Failure Checklist

1. Fallbacks: n/a; test artifact.
2. Truncation: the child physical addresses are oracle-derived (base plus index times stride), so frame drift fails the matrix.
3. Wrapping: the middle (256) and last (511) children are the boundary extremes of the fill.
4. Error codes: Unaligned, NonCanonical, NotMapped, GranularityMismatch, ArenaExhausted, and TlbFull are pinned by name.
