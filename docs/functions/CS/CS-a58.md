# ThreadTable::destroy

Function ID: CS-a58 (domain CS)

## Tier 1: Beginner

Destroys an exited thread's object: the state becomes Reaped and the stack, context token, TLS, affinity, owner, and accounting are scrubbed. The slot stays allocated for the reaper.

## Tier 2: Silicon Reality

O(1) plus O(TLS_PAIR_CAPACITY) for the TLS scrub: identifier resolution, one predicate call, and nine field clears (state, owner, stack, context, affinity, the three accounting counters, and the TLS store; the TLS clear writes its four pair slots). The scrub is one atomic mutation, so a reused slot can never observe a destroyed thread's resources or data. The exit code is discarded here; it is readable only in the Exited state.

## Silent Failure Checklist

1. Fallbacks: none; destroy scrubs or refuses.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: InvalidTid/TidEmpty/StaleTid from resolution, IllegalTransition when the thread is not Exited (live threads require exit or cancel first).
