# test_accounting_and_error_display

Function ID: CS-c41 (domain CS)

## Tier 1: Beginner

Checks that cpu-token charging is running-only and checked (overflow refused with the counter unchanged), that block and wake counts accumulate, that the counter and popcount witnesses agree, and that every error, state, and reason Display string is stable.

## Tier 2: Silicon Reality

O(1) per step over a four-slot table: refusal assertions for charging an embryo and a ready thread, a charge to the u64 ceiling with the overflow refusal and snapshot identity, two block/wake cycles accumulating the counters, and three fixed-string tables covering all 13 error variants, 6 state names, and 7 reason names.

## Silent Failure Checklist

1. Fallbacks: none; every charge outcome is asserted exactly.
2. Truncation: none; the counter is pinned at the exact u64 ceiling.
3. Wrapping: the checked add refuses the overflow with AccountingOverflow and the counter is unchanged (snapshot identity).
4. Error codes: IllegalTransition for charging a non-running thread, AccountingOverflow at the counter ceiling.
