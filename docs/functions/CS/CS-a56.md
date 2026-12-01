# ThreadTable::exit

Function ID: CS-a56 (domain CS)

## Tier 1: Beginner

Terminates a thread from any non-terminal state, records the exit code, and invalidates the saved register-context token. Terminal threads refuse a second exit.

## Tier 2: Silicon Reality

O(1): identifier resolution, one predicate call, two field writes. The code is recorded atomically with the state change, and the context token is invalidated in the same mutation. The exit code stays readable until destroy discards it.

## Silent Failure Checklist

1. Fallbacks: none; exit either records the exact code or refuses.
2. Truncation: none; the code is the full u64.
3. Wrapping: none.
4. Error codes: InvalidTid/TidEmpty/StaleTid from resolution, IllegalTransition when already Exited or Reaped.
