# civ-syscall proof_dispatch_unknown_total

Function ID: CS-e31 (domain CS)

## Tier 1: Beginner

Machine-checked claim over every possible 64-bit syscall number: the dispatcher never crashes, numbers outside the registry are rejected as the unknown-number error with the exact number echoed back, registry numbers proceed into argument validation, and each attempt is counted exactly once by the audit. The classifier's answer also equals the registry's answer for every number.

## Tier 2: Silicon Reality

Bounded model: the full symbolic u64 number domain with a fixed zero-word, token-less request against an empty capability view; unwind 8; proof-time only, excluded from all non-Kani builds by the cfg gate.

## Silent Failure Checklist

1. Fallbacks: none claimed; the unknown-number iff and the exactly-once audit count are pinned exactly.
1. Truncation: none; the number is symbolic over the whole domain and the error payload equality is asserted.
1. Wrapping: none exercised (the request carries no arithmetic).
1. Error codes: the unknown arm is pinned by exact match, and the two reachable known-number arms (arity and capability denial) are pinned by exclusion.
