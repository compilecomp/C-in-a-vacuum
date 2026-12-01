# proof_monotonic_comparison_totality

Function ID: CS-b42 (domain CS)

## Tier 1: Beginner

A machine-checked proof that the clock's "earlier than" comparison never breaks. The checker is handed every possible pair of two 64-bit timestamps (all pairs, not samples) and confirms: identical stamps are never before each other, distinct stamps are classified in exactly one direction, opposite points on the counter circle are the only unclassified pair (as documented), and the largest-value-to-zero wrap behaves as specified.

## Tier 2: Silicon Reality

Kani 0.68.0 / CBMC 6.11.0 bounded model check over the complete symbolic u64 pair space (the domain is finite, so the coverage is exhaustive, not sampled; unwind 8 covers the harness's straight-line body). The harness derives the expected classification from the modular forward distance itself and asserts before/after/elapsed_since agree with it for the equal, antipodal (exactly HALF_DOMAIN apart, both directions false), and ordinary arms; the u64::MAX-to-zero boundary (MAX precedes zero at modular distance one, distance one) and the advance wrap at MAX are asserted as fixed probes. This discharges the design.md 16.1 time-measurement order obligation (CIV-REQ-001) against the exact shipped source with no abstract model and no axioms (FV-1, sorry count 0). The run, verdict, and search budget are recorded in verification/proof-registry.json; the log lives in verification/evidence/kani/proof_monotonic_comparison_totality.log.

## Silent Failure Checklist

1. Fallbacks: none; a failing property aborts the run with a counterexample trace, it is never downgraded to a warning.
2. Truncation: none; the property is stated over whole u64 values on both sides.
3. Wrapping: the wrap boundary is an explicitly asserted arm, not an uncovered corner (MAX precedes zero; advance(1) at MAX lands at zero).
4. Error codes: none in the harness; assertion failure is the only failure mode and the result field records only an actually executed run (never an assumed pass).
