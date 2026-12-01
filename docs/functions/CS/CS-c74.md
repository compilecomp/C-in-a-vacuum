# test_line_lifecycle_and_nesting

Function ID: CS-c74 (domain CS)

## Tier 1: Beginner

A test that a line walks only the Disabled-Enabled-Disabled lifecycle, illegal transitions are refused without state change, and the nesting depth reaches the bound, refuses the increment there, drains to the floor, and refuses the decrement there.

## Tier 2: Silicon Reality

Pins the two-state machine with double-enable and double-disable refusals asserted against the observed state, and the nesting bound with 32 enters, a transactional NestingOverflow at depth 32, 32 leaves, and a transactional IllegalTransition at depth zero; the depth is observed through the table's snapshot after every refusal.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: IllegalTransition for lifecycle and floor refusals; NestingOverflow for the bound refusal.
