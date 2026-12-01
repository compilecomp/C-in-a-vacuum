# test_table_registration_paths

Function ID: CS-c76 (domain CS)

## Tier 1: Beginner

A test that registrations take the lowest free or the named vector, refuse reserved, in-use, zero-token, and zero-mask configurations, exhaust the slots, and release the claimed vector back to the allocator when a registration is refused.

## Tier 2: Silicon Reality

Pins the transactional claim revert: after a TableFull refusal on a one-slot table, the allocator's next lowest-free allocation is exactly the vector the refused registration had claimed (observed through a second allocator hand after the table drops it). Also pins VectorExhausted for an exhausted vector space and clean unregister from a saturated table.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: VectorReserved, VectorInUse, InvalidArgument, TableFull, and VectorExhausted are each asserted at their exact trigger.
