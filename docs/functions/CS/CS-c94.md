# test_level0_oneshot_fires_exactly_at_deadline

Function ID: CS-c94 (domain CS)

## Tier 1: Beginner

Checks the basic timer promise at the finest granularity: a timer set for tick 5 does not fire through tick 4, fires exactly once on the tick that reaches 5 with the id and token it was scheduled with, does not fire afterwards, and leaves the wheel empty. Before firing, the next-deadline query keeps reporting it.

## Tier 2: Silicon Reality

The two-sided exactness edge: driving to deadline - 1 asserts zero fires and next_deadline still Some(5) (never earlier), then driving to deadline + 3 asserts exactly one fire at tick 5 with the scheduled identifier, callback token, and the one-shot's rearmed = false (never later, never twice). The post-expiry wheel is asserted fully empty (timer_count 0, next_deadline None, overflow_drops 0), which is the no-stuck-entry residual the Kani accounting harness (CS-b46) generalizes over symbolic deadlines in the same window. The driver collects (tick, record) pairs so the fire tick is compared, not inferred from the record. Host-target scaffolding only; the level-one through level-three windows of the same property are test CS-c95 and the symbolic form is harness CS-b43.

## Silent Failure Checklist

1. Fallbacks: none; every fire is recorded and the count is asserted, so a lost or duplicated fire fails the test.
2. Truncation: none; the identifier and token are compared whole.
3. Wrapping: none exercised (near-zero window); the fire tick is compared as an exact u64.
4. Error codes: none expected on the accepted paths (an unexpected typed failure fails the test via the driver's expect).
