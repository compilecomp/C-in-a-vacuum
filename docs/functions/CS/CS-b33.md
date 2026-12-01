# proof_nesting_bound

Function ID: CS-b33 (domain CS)

## Tier 1: Beginner

Kani harness proving the nesting depth never exceeds NESTING_BOUND, the increment is refused with NestingOverflow exactly at the bound, the decrement is refused with IllegalTransition exactly at the floor, and every refusal leaves the depth unchanged.

## Tier 2: Silicon Reality

Bounded model check: deterministic drives first to the bound (32 enters) then to the floor (32 leaves), each followed by a three-step symbolic enter/leave sequence with a shadow depth that must track the line exactly at every step; unwind 48. The refusal classifications are asserted as biconditionals against the pre-call depth, which is what makes every refusal transactional rather than merely typed. VERIFIED (recorded cargo kani run 2026-12-01, 2 vCPU/4 GiB: 120 checks, 0 failed).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; the model bound (bound/floor drives plus two three-step symbolic sequences) is declared in the registry entry.
3. Wrapping: the shadow depth arithmetic is exact on reachable paths (enter below the bound, leave above the floor).
4. Error codes: unexpected error classes panic the harness (broken precondition); property violation aborts cargo kani.
