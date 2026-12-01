# test_ticket_lock_release_without_hold

Function ID: CS-c53 (domain CS)

## Tier 1: Beginner

A test that releasing a lock nobody holds, and releasing twice after a full release, both fail with a typed error and leave the counters exactly where they were.

## Tier 2: Silicon Reality

Three refusal scenarios with the two-counter state witness compared as a tuple: release on a fresh lock (both counters zero), release on a restored single-ticket state after its one legal release, and the from_counters validation rejecting a served counter above the allocation counter. The double-release guard is the property that keeps now_serving <= next_ticket, the precondition of the mutual-exclusion core; the restoration constructor is the lock-debugging path (design.md 3.5). Any partial mutation of either counter fails the tuple comparison.

## Silent Failure Checklist

1. Fallbacks: none; refusals must be the typed NotHeld or InvalidArgument.
2. Truncation: none; both counters are compared whole.
3. Wrapping: none; no arithmetic runs on the refusal paths.
4. Error codes: NotHeld for both holder-less releases, InvalidArgument for the invariant-violating restoration; anything else fails the test.
