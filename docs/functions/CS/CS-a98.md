# IrqLine::storm

Function ID: CS-a98 (domain CS)

## Tier 1: Beginner

The storm verdict: true when the current measurement window has counted at least STORM_THRESHOLD delivered events.

## Tier 2: Silicon Reality

A pure u64 comparison over the recorded window state: total over the whole counter space with no panic path (pinned by Kani harness CS-b35 over a symbolic u64 seed plus bounded advance/record sequences). The verdict is deliberately separable from the mitigation policy: the caller decides what a storm verdict does, the model only decides that the threshold decision is exact and reproducible.

## Silent Failure Checklist

1. Fallbacks: none; the verdict is a pure predicate.
2. Truncation: none; the window counter is a whole u64.
3. Wrapping: the comparison is total; saturated counters compare without special cases.
4. Error codes: none; a verdict, not an error path.
