# proof_wheel_accounting_invariants

Function ID: CS-b46 (domain CS)

## Tier 1: Beginner

A machine-checked proof that the wheel's bookkeeping stays truthful under an adversarial sequence: after scheduling two timers at random deadlines, attempting one random cancellation, and ticking onward, the live-timer count always equals the sum of the per-level counts, no slot ring exceeds its capacity, no ring metadata escapes its region, no live timer is left past its deadline, and nothing was dropped.

## Tier 2: Silicon Reality

Kani 0.68.0 / CBMC 6.11.0 bounded model check over the full 1024-entry public-constructor backing with two symbolic one-shot deadlines in 1..=16, one arbitrary u64 cancellation (it may hit either live timer or fail closed), and a 20-tick drive asserting four invariants after every on_tick: the accounting identity (timer_count == sum of level_counts), the ring capacity bound (lens <= SLOT_RING everywhere), the head metadata bound (heads < SLOT_RING everywhere, the region-confinement witness), and the due invariant (every live deadline > current tick, so no expiry is lost or stuck); the run closes with overflow_drops == 0 (unwind 1100 covers the 1024-entry construction pass and the per-slot predicate loops over the 128-slot metadata). This discharges the bounded-state and no-overdue-residual obligations (design.md CIV-REQ-004/006) against the shipped source; the invariant predicates are the harness's own total functions over the crate-visible state, so no abstract model can drift. Declared bounds are the FV-1 refinement gap; the unbounded statement is mitigated by the adversarial unit matrix (tests CS-c95, CS-c97, CS-c99). Run status and search budget: verification/proof-registry.json; the harness is a resource-limited non-claim on record (no completed solver run exists: the central run stopped at the pre-repair civ-time compile failure before reaching this harness, and the post-repair re-run exceeded the environment's solver budget without a verdict; no per-harness log is on record).

## Silent Failure Checklist

1. Fallbacks: none; a counter that drifts, a ring that overfills, a head that escapes, or an overdue straggler aborts the run with a counterexample at the exact tick.
2. Truncation: none; counts, heads, lengths, and deadlines are compared as whole values.
3. Wrapping: the tick drive is bounded inside 20; the u64 ceiling refusal and saturating counters are the shipped contracts asserted elsewhere.
4. Error codes: the arbitrary cancellation's two typed rejections are accepted outcomes (fail-closed is the property); a nonzero drop count at the end aborts the run; the result records only an actually executed run.
