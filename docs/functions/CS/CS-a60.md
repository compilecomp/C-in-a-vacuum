# ThreadState::can_transition

Function ID: CS-a60 (domain CS)

## Tier 1: Beginner

Answers whether one thread state may legally change into another. Everything else in the thread manager asks this predicate before changing a state.

## Tier 2: Silicon Reality

O(1) total predicate: one match over the state pair, at most two discriminant comparisons per arm. Ten legal edges (admission, dispatch, preemption, block, wake, four termination edges, destruction) and every other pair is false; payload data (exit code, block reason) never affects legality.

## Silent Failure Checklist

1. Fallbacks: none; every pair has an exact answer.
2. Truncation: none; payload variants compare by discriminant only.
3. Wrapping: none.
4. Error codes: none at this layer; illegal pairs surface as IllegalTransition at the table layer with the state unchanged.
