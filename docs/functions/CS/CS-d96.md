# civ-pci test_msix_table_placement_fits_and_rejects

Function ID: CS-d96 (domain CS)

## Tier 1: Beginner

Places the table exactly at a window boundary (a full-window table whose base equals the window base), then rejects the off-by-one fit, a BAR index with no decoded window, and a table whose offset arithmetic overflows; the pure fit predicate is pinned at its boundaries including the overflow arm near the number ceiling.

## Tier 2: Silicon Reality

O(1) test runtime: two window sets (a four-kilobyte 32-bit window and a one-megabyte 64-bit window), five placements, and four direct predicate calls; the overflow arm feeds the maximum offset value so the checked add fails inside the predicate and the wrap attempt classifies as not fitting.

## Silent Failure Checklist

1. Fallbacks: none; every rejection is typed and no placement is returned with it.
2. Truncation: the overflow arm is the scenario's target (fails closed, never wraps into the window).
3. Wrapping: the fit predicate's arithmetic is checked throughout; the near-ceiling probe proves the wrap attempt classifies as not fitting.
4. Error codes: MsixOutsideBar (the fit and overflow arms), MsixBadBir asserted by exact equality.
