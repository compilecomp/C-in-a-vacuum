# ThreadTable::unblock

Function ID: CS-a55 (domain CS)

## Tier 1: Beginner

Wakes a blocked thread back to the Ready state and counts the wake. Waking a thread that is not blocked is refused.

## Tier 2: Silicon Reality

O(1): identifier resolution, one discriminant check, one saturating add on the wake count, one state write. The saved context token is left in place because the registers are loaded only at dispatch. The named operation performs exactly one machine edge (Blocked to Ready), so waking a running or ready thread is a typed refusal.

## Silent Failure Checklist

1. Fallbacks: none; wake either lands or refuses.
2. Truncation: none.
3. Wrapping: wake_count saturates at u64::MAX (declared bound).
4. Error codes: InvalidTid/TidEmpty/StaleTid from resolution, IllegalTransition when not Blocked.
