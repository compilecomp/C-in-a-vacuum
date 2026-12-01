# test_line_id_fail_closed_generation

Function ID: CS-c77 (domain CS)

## Tier 1: Beginner

A test that the identifier encoding round-trips, a retired identifier fails closed on every operation after unregister, forged identifiers classify into the three typed classes, and the slot-reuse successor is a distinct identifier.

## Tier 2: Silicon Reality

Pins destroy-closes-access across lookup, raise, enable, disable, mask, unmask, set_affinity, enter_nesting, leave_nesting, and advance_window; the forged classes are exercised by slot index beyond the table (LineIdInvalid), an unregistered slot (LineIdEmpty), and a generation mismatch (StaleLineId); the successor reuses the slot with generation one and the retired identifier still fails after the reuse.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: LineIdInvalid, LineIdEmpty, and StaleLineId are the only acceptable refusals, each at its exact trigger.
