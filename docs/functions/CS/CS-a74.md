# TicketLock::from_counters

Function ID: CS-a74 (domain CS)

## Tier 1: Beginner

Rebuilds a ticket lock from explicit counter values, for lock debugging and verification. It accepts the pair only when the served counter is at most the allocation counter; every other pair is refused with a typed error.

## Tier 2: Silicon Reality

O(1): one comparison plus construction (a const fn; no allocation). This is the lock-debugging state-restoration path (design.md 3.5 names lock debugging as a component) and the total way for tests and proofs to reach boundary states, such as the u32::MAX ticket ceiling or the maximum 2^32-1 in-flight window, without performing 2^32-1 live acquires. There is no atomic instruction mapping of its own in the model: the restored state is exactly a state the linearized LOCK XADD transitions could have produced, because the validation admits exactly the reachable invariant region (now_serving <= next_ticket); the port's debugging path reads the counters the same way (plain loads inside a quiescent or guarded window, ticket CEP-96). Production code constructs the lock with new().

## Silent Failure Checklist

1. Fallbacks: none; an invariant-violating pair is refused rather than clamped.
2. Truncation: none; both u32 counters are stored whole.
3. Wrapping: none; validation happens before construction, and no arithmetic runs.
4. Error codes: InvalidArgument when now_serving > next_ticket; no state exists on error (test_ticket_lock_release_without_hold).
