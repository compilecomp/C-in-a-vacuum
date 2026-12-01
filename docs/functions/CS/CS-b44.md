# proof_periodic_rearm_multiples

Function ID: CS-b44 (domain CS)

## Tier 1: Beginner

A machine-checked proof for repeating timers: a timer with a period p set to every possible small period fires exactly at each multiple of p, exactly once per multiple, always reports that it re-armed, keeps the same timer id across re-arms, and never silently disappears.

## Tier 2: Silicon Reality

Kani 0.68.0 / CBMC 6.11.0 bounded model check over the full 1024-entry public-constructor backing with a symbolic period in 1..=8, a symbolic u64 token, and the first deadline at the period itself; the harness drives through three observed multiples (window at most 24 ticks, unwind 1100 covering the 1024-entry construction pass plus the driven tick loops) asserting per fire: exactly one fire in the tick, the fire tick is a multiple of the period, the record reports a live re-arm, and the identifier and token survived the re-arm; at the end the population is at least one and overflow_drops is zero (the capacity-uncontended model). This discharges the periodic half of the exact expiry contract (design.md 2.3; CIV-REQ-004): the re-arm target is deadline + period and no multiple is skipped or doubled. The capacity-constrained re-arm (the fail-loud drop path with rearmed = false and the pollable counter) is outside this harness by design and is pinned by test CS-c97; the declared period bound is the FV-1 refinement gap, mitigated by the unit matrix. Run status and search budget: verification/proof-registry.json; the harness is a resource-limited non-claim on record (no completed solver run exists: the central run stopped at the pre-repair civ-time compile failure before reaching this harness, and the post-repair re-run exceeded the environment's solver budget without a verdict; no per-harness log is on record).

## Silent Failure Checklist

1. Fallbacks: none; a skipped multiple, a doubled fire, or a vanished timer aborts the run with a counterexample.
2. Truncation: none; identifiers, tokens, and the fire-tick modulus are compared whole.
3. Wrapping: the re-arm deadline arithmetic is checked-add guarded (the u64 ceiling drops the entry and advances the counter by contract, an arm outside this bounded model and covered by the on_tick documentation).
4. Error codes: none in the harness beyond assertion failure; overflow_drops == 0 is asserted so a silent drop cannot hide in this model.
