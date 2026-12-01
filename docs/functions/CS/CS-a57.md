# ThreadTable::cancel

Function ID: CS-a57 (domain CS)

## Tier 1: Beginner

Cancels a thread from any non-terminal state, recording the reserved cancellation exit code. Exited and Reaped threads refuse cancellation.

## Tier 2: Silicon Reality

O(1): the exit core with the fixed CANCELLED_EXIT_CODE (u64::MAX). Cancellation and voluntary exit share one checked path, so the machine has a single termination authority; the reserved code is the only distinction. A voluntary exit passing exactly u64::MAX is indistinguishable from cancellation by code alone (documented assumption).

## Silent Failure Checklist

1. Fallbacks: none; cancel either records the reserved code or refuses.
2. Truncation: none; the code is the full reserved u64 value.
3. Wrapping: none.
4. Error codes: InvalidTid/TidEmpty/StaleTid from resolution, IllegalTransition when the thread is terminal.
