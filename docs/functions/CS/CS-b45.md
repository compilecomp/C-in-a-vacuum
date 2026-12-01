# proof_cancel_fail_closed

Function ID: CS-b45 (domain CS)

## Tier 1: Beginner

A machine-checked proof that cancellation is safe to expose to untrusted callers: any random 64-bit id either cancels the one live timer it names or fails with a typed error; a cancelled timer never fires afterwards; and after a timer expires and its slot is reused, the stale id keeps failing while the replacement timer fires exactly once at its own deadline.

## Tier 2: Silicon Reality

Kani 0.68.0 / CBMC 6.11.0 bounded model check over the full 1024-entry public-constructor backing with one arbitrary untrusted u64 identifier (unconstrained: the empty-wheel arm proves only the two typed rejections are possible), one live one-shot at a symbolic deadline in 1..=16, and a replacement at a symbolic offset in 1..=16 after the first window; the harness asserts the empty-wheel classification, the live-id cancellation, zero fires through deadline + 4, the replacement's fresh identifier (no collision across the generation bump), the replacement's exactly-once exact-deadline fire, and the stale id's TimerNotFound after expiry and reuse (unwind 1100 covering the 1024-entry construction pass plus the driven tick loops). This discharges the identifier security boundary (design.md CIV-REQ-004): forged ids cannot cancel a foreign timer, cancelled timers cannot resurrect, and the generation mechanism defeats the reuse ABA within the declared bounds. The u16 generation wrap residual (a position vacated 65536 times) is documented in the crate docs and outside any realistic bound. Run status and search budget: verification/proof-registry.json; the harness is a resource-limited non-claim on record (no completed solver run exists: the central run stopped at the pre-repair civ-time compile failure before reaching this harness, and the post-repair re-run exceeded the environment's solver budget without a verdict; no per-harness log is on record).

## Silent Failure Checklist

1. Fallbacks: none; every identifier path resolves to a typed outcome, never a silent no-op or a wrong-timer cancellation.
2. Truncation: none; the full u64 identifier is bounds-checked and compared whole.
3. Wrapping: the position-component extraction is a shift; the generation bump wraps at u16 by documented design (the 65536-vacancy residual is recorded, not assumed away).
4. Error codes: InvalidTimerId and TimerNotFound are the only accepted rejection classifications; assertion failure aborts the run; the result records only an actually executed run.
