# test_spawn_validates_arguments

Function ID: CS-c34 (domain CS)

## Tier 1: Beginner

Checks that spawn refuses a zero owner and a zero affinity mask, records the stack, owner, affinity, and Embryo state exactly, fills the table, reports exhaustion, and leaves state unchanged on a refused spawn.

## Tier 2: Silicon Reality

O(SLOTS) test steps over a four-slot table: two refusal assertions, seven content assertions on the spawned thread, a fill loop with slot-order checks, and a snapshot comparison proving the refused spawn is transactional.

## Silent Failure Checklist

1. Fallbacks: none; every spawn outcome is asserted exactly.
2. Truncation: the fill loop asserts the ascending slot order implied by the free-chain build.
3. Wrapping: none.
4. Error codes: InvalidArgument for zero owner and zero affinity, TableFull at capacity.
