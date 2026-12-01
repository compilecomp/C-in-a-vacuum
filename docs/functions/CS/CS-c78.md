# test_affinity_mask_intent

Function ID: CS-c78 (domain CS)

## Tier 1: Beginner

A test that a zero affinity mask is refused, a nonzero mask updates the routing, a masked line suppresses delivery and counts a masked drop, delivery resumes after unmask, a disabled line also counts drops, and suppressed events never enqueue deferred work.

## Tier 2: Silicon Reality

Pins masking as recorded intent with observable accounting: the suppressed event leaves events_total and window_events unchanged while masked_drops increments, so suppression is auditable rather than silent; the deferred ring stays empty across both suppression classes.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: InvalidArgument for the zero mask; Masked is the classification of suppressed raises.
