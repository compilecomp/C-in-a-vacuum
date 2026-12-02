# civ-pci test_bridge_tree_rejects_overlap_containment_and_cycle

Function ID: CS-d94 (domain CS)

## Tier 1: Beginner

Accepts a legal nested tree (a root with a child inside its window — the ancestor overlap is the legal shape), then rejects each topology defect in isolation: two siblings with overlapping windows, a child whose window escapes its parent's, a parent index pointing outside the list, a two-bridge parent cycle, and a self-parent.

## Tier 2: Silicon Reality

O(1) test runtime over two-record lists: five validator calls with exact-equality assertions; each list mutates exactly one property away from the legal baseline, so the classification is unambiguous, and the accessor round trips pin the record fields the validator read.

## Silent Failure Checklist

1. Fallbacks: none; every defect is its typed rejection and the records are never rewritten.
2. Truncation: the dangling parent index is the scenario's target.
3. Wrapping: none exercised.
4. Error codes: BridgeOverlap, BridgeWindowInvalid, BridgeCycleDetected asserted by exact equality.
