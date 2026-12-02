# civ-block proof_timeout_fire_exactness

Function ID: CS-e20 (domain CS)

## Tier 1: Beginner

Machine-checked claim over one symbolic deadline in a sixteen-tick window and one symbolic clock reading at or below one past it: the timeout fires exactly when the deadline is strictly before the reading (equal is the typed not-yet-due error with zero mutation), a fired request carries the kernel-minted timeout status and never fires again (the scan, a replayed device completion, and a second expiry all reject), and after the drain the identifier fails closed as stale.

## Tier 2: Silicon Reality

Bounded model: one in-flight request over four-entry backings, one symbolic deadline and clock pair inside the declared windows, and a follow-up scan tick one past the reading; the firing arm walks duplicate, drain, and stale rejections with snapshot witnesses; unwind bound twelve.

## Silent Failure Checklist

1. Fallbacks: none claimed; the strict boundary is asserted on both sides.
2. Truncation: not applicable.
3. Wrapping: the tick window is sixteen, far inside the u64 domain; the deadline compare is total.
4. Error codes: DeadlineNotReached, DuplicateCompletion (twice), and StaleCompletion (twice) are pinned by exact equality.
