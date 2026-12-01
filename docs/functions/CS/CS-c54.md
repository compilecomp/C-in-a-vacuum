# test_ticket_lock_overflow_boundary

Function ID: CS-c54 (domain CS)

## Tier 1: Beginner

A test that places the ticket counter at its 32-bit ceiling and checks that acquiring then fails with a typed error, the state is unchanged, the last outstanding ticket still releases, and the exhausted lock refuses forever.

## Tier 2: Silicon Reality

The ceiling states are built through the from_counters lock-debugging path (2^32-1 live acquires are outside test budgets; the Kani witness uses the same restoration pattern): next_ticket = u32::MAX with now_serving = 0 is the maximum 2^32-1 in-flight window, and next_ticket = u32::MAX with now_serving = u32::MAX - 1 is the last held state. The refusal assertions pin the honest lifetime bound (the lock issues 2^32-1 tickets total, then fails closed forever, ticket CEP-97) and the no-ABA argument (fresh-lock tickets 0 and 1 are distinct values; ticket values are never reused because the counters never wrap).

## Silent Failure Checklist

1. Fallbacks: none; the ceiling is a typed refusal, never a silent wrap.
2. Truncation: none; the counters are compared as whole u32s against u32::MAX.
3. Wrapping: wrapping is unreachable by construction; this test pins the boundary that makes it so.
4. Error codes: TicketOverflow at the ceiling with both counters unchanged; anything else fails the test.
