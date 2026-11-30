# ProcessTable::transition

Function ID: CS-c04 (domain CS)

## Tier 1: Beginner

Moves a resolved process to a target lifecycle state, refusing every illegal transition.

## Tier 2: Silicon Reality

O(1): three identifier checks (bounds, occupancy, generation), one legal-transition predicate call, one state write; exactly the lower bound for a checked transition. The predicate in ProcessState::can_transition is the sole transition authority, so no public path bypasses it.

## Silent Failure Checklist

1. Fallbacks: none; refusal is the specified behavior.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: InvalidPid, PidEmpty, StalePid, IllegalTransition; state unchanged on every rejection.
