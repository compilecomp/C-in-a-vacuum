# civ-boot test_page_plan_accepts_identity_image_layout

Function ID: CS-d15 (domain CS)

## Tier 1: Beginner

Pins the writer's input contract: a code, data, and read-only identity mapping with disjoint pages plans exactly, with declaration-order accessors, an exact mapping count and page sum, and a fail-closed out-of-range accessor; the highest canonical page maps as a full one-page range ending exactly at the domain top; and an empty mapping plans with zero pages.

## Tier 2: Silicon Reality

O(1) test runtime: three intent lists, three builds, and twelve scalar assertions; the top-page arm is the boundary complement of the rejection scenario's beyond-top arm (the same start address with a one-page length must pass), pinning the exclusive-end semantics of the range law.

## Silent Failure Checklist

1. Fallbacks: none; counts, order, and sums are asserted exactly.
2. Truncation: not applicable.
3. Wrapping: the page-sum assertions cover the multi-mapping accumulation.
4. Error codes: none expected; any error fails the scenario.
