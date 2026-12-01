# proof_stack_validation_total

Function ID: CS-b15 (domain CS)

## Tier 1: Beginner

A Kani harness proving stack validation is total: every (base, size) u64 pair is either accepted with all invariants holding or rejected with the exact typed error, and no input panics.

## Tier 2: Silicon Reality

Bounded model check over the full u64 domain for both arguments; unwind 16 covers the constructor arms. Pins the exact classification biconditional (misaligned, zero or non-page-multiple size, unrepresentable range) and the stored top == base + size invariant on acceptance. Result: VERIFIED in the recorded central run 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB; 0 of 84 failed; log verification/evidence/kani/proof_stack_validation_total.log).

## Silent Failure Checklist

1. Fallbacks: none; every assertion is a required property.
2. Truncation: none; both arguments span the full u64 range.
3. Wrapping: base + size overflow is the classified StackOverflow case, never a panic.
4. Error codes: expect failures panic the harness (broken precondition); property violation aborts cargo kani with a counterexample.
