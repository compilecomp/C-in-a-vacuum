# civ-pci validate_bridge_tree

Function ID: CS-d85 (domain CS)

## Tier 1: Beginner

Checks a collected bridge list as a bus tree before anyone programs bus numbers: every parent reference points inside the list, every parent chain ends at a root (a cycle is a typed rejection, never a hang), every child's bus window sits inside its parent's window, and no two bridges outside an ancestor chain have overlapping windows (a parent properly contains its children, so that overlap is the legal shape). All walks are iterative with explicit step bounds, so a cyclic list can neither hang nor recurse.

## Tier 2: Silicon Reality

O(n^2) worst case (a pairwise overlap scan with a bounded ancestry walk per pair), n the list length; the parent-bound, cycle, and containment passes are one linear scan each with an explicit step counter bounded by the list length; no allocation, no recursion, nothing mutated. The ancestry helper's own bound is defense in depth (cycles were already rejected).

## Silent Failure Checklist

1. Fallbacks: none; every topology defect is a typed rejection and the list is never rewritten.
2. Truncation: a parent index outside the list is the invalid-window rejection before any dereference.
3. Wrapping: the step counters are compared, not computed with; no wrap is reachable.
4. Error codes: BridgeWindowInvalid (dangling parent, containment violation), BridgeCycleDetected, BridgeOverlap, in the documented pass order.
