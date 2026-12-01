# test_schedule_rejects_stale_and_beyond_horizon

Function ID: CS-c93 (domain CS)

## Tier 1: Beginner

Checks the deadline boundary rules: a deadline at or before the current tick is refused, a deadline at or past the wheel's maximum lookahead is refused, and the wheel's whole internal state is byte-identical after each refusal. A deadline exactly one tick inside the horizon is accepted, twice (two timers share the far slot).

## Tier 2: Silicon Reality

The horizon is taken at the exact edges: deadline 0 and deadline == current (both stale arms of the <= comparison), TICK_HORIZON and TICK_HORIZON + 1 both rejected (the >= arm), and current + TICK_HORIZON - 1 accepted - the 64^4 = 2^24-tick lookahead boundary is a two-sided edge, not a one-sided estimate. Transactionality is proven by full-state snapshot comparison (tick, counts, drops, per-level counts, heads, lengths, all 1024 generations, all 1024 entries) before and after the four rejections: the stale and horizon checks precede the first mutation in the schedule path, so a rejection cannot leak a minted identifier, a counter bump, or a backing write. The accepted pair also pins the level-three placement accounting (both timers counted at the coarsest level). One snapshot comparison of roughly 3 KiB of owned state on the host target; the code under test stays allocation-free.

## Silent Failure Checklist

1. Fallbacks: none; a rejected deadline inserts nothing (the snapshot proves it) and no nearest-in-range deadline is substituted.
2. Truncation: none; the u64 deadline is compared whole against the exact horizon.
3. Wrapping: remaining is computed only after the stale check, so the subtraction cannot wrap; the horizon check bounds it above.
4. Error codes: DeadlineNotFuture (both stale arms) and DeadlineBeyondHorizon (both horizon arms), with byte-identical state after each.
