# civ-syscall proof_audit_counter_saturates

Function ID: CS-e35 (domain CS)

## Tier 1: Beginner

Machine-checked claim over a bounded sequence of dispatch attempts: each attempt increments exactly the counter of its outcome class by exactly one, the other three counters are untouched, the allowed counter (starting two below its ceiling) crosses saturation and then holds instead of wrapping, and nothing crashes.

## Tier 2: Silicon Reality

Bounded model: a four-iteration sequence whose per-iteration request shape is symbolic over the four fixed fixtures (allowed read, arity-denied read, token-less read, unknown number) against a one-slot view; unwind 48; longer sequences and pre-saturated denial counters are unit-pinned.

## Silent Failure Checklist

1. Fallbacks: none claimed; the exactly-once-per-attempt and hold-at-saturation semantics are pinned exactly.
1. Truncation: none; counters are compared directly.
1. Wrapping: wrap-around is the property's negation: the final assertion pins the counter at or below the 32-bit maximum after crossing saturation.
1. Error codes: none; the property is about counters, and the four shapes cover all four audit classes.
