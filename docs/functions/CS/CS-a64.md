# on_tick

Function ID: CS-a64 (domain CS)

## Tier 1: Beginner

The tick judge. After each timer tick, hand it the level the current thread runs at and how many ticks of its slice it has consumed; it answers keep running, or preempt and re-enter one level lower. A level number outside the queue's range is always preempt (fail closed).

## Tier 2: Silicon Reality

At most two comparisons, no memory access, no allocation. The linearization point is the evaluation of consumed_in_slice >= QUANTUM at call entry; the function is pure, so the decision is stable under replay. The decision rule is exact: Keep iff the level index is below PRIORITY_LEVELS and the consumed count is below QUANTUM (4); every other argument pair returns PreemptToNext. The input domain is exhaustive over all 2^8 x 2^16 pairs in the Kani harness CS-b21.

## Silent Failure Checklist

1. Fallbacks: none; there is no silent default: the fail-closed arm (invalid level preempts) is the documented behavior.
2. Truncation: the u8 level is widened with usize::from before the range comparison; no narrowing conversions.
3. Wrapping: none; the function performs comparisons only, no arithmetic.
4. Error codes: none by design: the signature carries no error channel, and the caller's re-entry path (enqueue or demote) is the typed validator that follows the decision.
