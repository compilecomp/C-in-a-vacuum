# civ-exn Kani proof_policy_total_deterministic

Function ID: CS-b39 (domain CS)

## Tier 1: Beginner

The Kani harness that proves the delivery policy is a total, deterministic
function that never leaks a kernel fault to the user path: for every u8
vector, both privilege modes, and both nesting values, decide returns
exactly one verdict from the closed set; a repeated call returns the same
verdict; kernel-mode faults, nested faults, and non-deliverable classes
never return DeliverToUser; no input returns the declared-empty
ContainedRetry verdict; and the decoded page-fault bits never change the
verdict.

## Tier 2: Silicon Reality

The harness builds a symbolic vector, a symbolic mode bit, and a
symbolic nesting bit, constructs the context through the validated public
constructor (so the out-of-range refusal arm is proven too: exactly the
vectors at or above 32 refuse with VectorOutOfRange), and asserts the
closed-set membership, determinism, the three never-deliver guards, and
the payload invariance over a second symbolic page-fault context with a
symbolic error code. The unwind bound is 8; decide is constant work. The
kernel-never-delivers property is the security boundary between design.md
3.1 kernel exception handling and 3.7 user exception delivery; the
declared-empty ContainedRetry arm enforces design.md 17.3 (no recoverable
failure without an implemented and tested recovery path). The scope is
bounded per the registry entry: one decision per input, no sequences; the
host sweep test_policy_total_sweep_no_contained_retry mirrors the
property over the same input space for regression runs without Kani.

## Silent Failure Checklist

1. Fallbacks: none; every input yields exactly one verdict; the fail-closed default (FatalKernel) is reachable only through the documented rule chain.
2. Truncation: none; the verdict is a closed enumeration.
3. Wrapping: none; decide performs comparisons only.
4. Error codes: the construction arm pins that VectorOutOfRange is the only constructor refusal for out-of-range vectors.
