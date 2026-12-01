# AdaptiveProportionTest::observe

Function ID: CS-a86 (domain CS)

## Tier 1: Beginner

Feeds one sample to the adaptive-proportion health test and returns the verdict: Unhealthy exactly when the first sample of the current window recurs more than the cutoff inside that window.

## Tier 2: Silicon Reality

O(1): one branch, one saturating increment, one window-rollover comparison. The verdict is checked before window rollover so the alarm is never swallowed by a boundary. Only the window's first sample is tracked in this model; the declared subset is documented in the crate limitations.

## Silent Failure Checklist

1. Fallbacks: none; the verdict is the exact tumbling-window predicate.
2. Truncation: occurrences cannot exceed the window length by construction.
3. Wrapping: saturating increments guard arbitrary histories.
4. Error codes: none; the verdict is Healthy or Unhealthy(ProportionExcess).
