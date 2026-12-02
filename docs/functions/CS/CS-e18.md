# civ-block proof_merge_adjacent_exact

Function ID: CS-e18 (domain CS)

## Tier 1: Beginner

Machine-checked claim over one symbolic pending request and one symbolic candidate: the merge decision equals exactly the independent predicate (same opcode, same buffer class, combined count inside the field domain, and exact adjacency in one direction), the applied merge grows the pending entry in place with the exact merged geometry, the partner's buffer, and the earlier deadline, no ring entry is consumed or reordered, and a full-capacity adjacent pair does not merge.

## Tier 2: Silicon Reality

Bounded model: one pending and one candidate over the masked windows with the adjacency conditions recomputed independently in the harness, plus a concrete capacity probe at the u16 count boundary; unwind bound twelve.

## Silent Failure Checklist

1. Fallbacks: none claimed; the decision, geometry, buffer, and deadline are asserted structurally.
2. Truncation: not applicable.
3. Wrapping: the count-sum bound is recomputed in u32 in the oracle; the overflow arm is the concrete capacity probe.
4. Error codes: none on the decision path; the outcome variants (NoMerge, MergeFront, MergeBack, Queued, Merged) are asserted exactly.
