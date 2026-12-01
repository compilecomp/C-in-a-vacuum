# proof_oneshot_deadline_exact

Function ID: CS-b43 (domain CS)

## Tier 1: Beginner

A machine-checked proof that a one-shot timer goes off exactly when it should: never before its deadline, exactly on the deadline tick, exactly once, with the right timer id and callback token, and never again afterwards. The checker tries every deadline in the near window and every deadline in a window that forces the timer through a mid-level cascade first.

## Tier 2: Silicon Reality

Kani 0.68.0 / CBMC 6.11.0 bounded model check over the full 1024-entry public-constructor backing with symbolic deadlines constrained to the declared bounds: 1..=16 (level-zero window) and 65..=80 (level-one window, crossing the cascade boundary at tick 64), plus a symbolic u64 token, driving every tick through deadline + 4 and asserting the fire tick, the fired record's identity fields, the one-shot rearmed flag, the exactly-once count, and the empty wheel afterwards (unwind 1100 covers the 1024-entry construction fill plus the driven tick loops). One wheel is built and driven through two arms in one harness, the cascade-mediated far deadline first and the direct level-zero deadline after the wheel empties, so both placements are discharged in the same run. This is the exact-expiry half of the design.md 2.3 / 3.4 timer contract (CIV-REQ-004) against the shipped source, bounded as declared; the level-two and level-three cascades are covered by the driven unit matrix (test CS-c95, 262144 model ticks) rather than symbolically, and the unbounded gap is recorded as the FV-1 refinement bound. Run status and search budget: verification/proof-registry.json; the harness is a resource-limited non-claim on record (no completed solver run exists: verification/evidence/kani/proof_oneshot_deadline_exact.log records the pre-repair module-split compile failure of the central run, and the post-repair re-run exceeded the environment's solver budget without a verdict).

## Silent Failure Checklist

1. Fallbacks: none; a fire off the deadline, a double fire, a missing fire, or a wrong identifier aborts the run with a counterexample.
2. Truncation: none; the fired record's u64 identifier and token are compared whole.
3. Wrapping: not exercised here by design (deadlines are bounded near zero); the tick counter's u64 ceiling refusal is pinned by the on_tick contract and the arithmetic is checked-add guarded.
4. Error codes: none in the harness beyond assertion failure; the result field records only an actually executed run.
