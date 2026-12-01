# proof_rate_limit_drop_only_at_limit

Function ID: CS-b49 (domain CS)

## Tier 1: Beginner

A Kani harness proving the rate limiter's exactness: a drop verdict happens only when the key's window count is exactly at the limit (never below), an allow either opens a new window or increments the count by exactly one, a drop changes only the drop counter, and an untracked key becomes tracked on allow.

## Tier 2: Silicon Reality

Bounded model check: 9 nondeterministic decisions on one fixed (facility, message id) key (RATE_LIMIT_PER_WINDOW = 8 in-window allows plus one, so a single window can fill to the limit and the DropByRateLimit arm is reachable rather than vacuous; the earlier 6-decision bound left the drop verdict unreachable, and the harness was widened in review to make the drop-at-limit claim non-vacuous) with symbolic ticks assumed non-decreasing against the tracked window start; the harness snapshots the window accounting and the drop counter before each permit and asserts the exact post-state per arm: new-window allow (window start at the tick, count 1), in-window allow (count +1, window stable, count bounded), drop (count at the limit, accounting byte-identical, drop counter +1), and no reachable error within the bound. Unwind 16 covers the 8-slot scans and the 9-step outer loop. VERIFIED (recorded run, kani 0.68.0 / CBMC 6.11.0): all checks UNSAT-class within the bound; log in verification/evidence/kani/proof_rate_limit_drop_only_at_limit.log. Tick regression and table exhaustion are excluded by assumption and covered by tests CS-c106 and CS-c107, the declared refinement note.

## Silent Failure Checklist

1. Fallbacks: none; the verdict is proven to be an exact function of the state and arguments.
2. Truncation: none; counts and ticks are compared whole.
3. Wrapping: the window end uses saturating arithmetic in the source under proof; the drop counter is proven exact (not merely bounded).
4. Error codes: no error class is reachable within the bound (the proof asserts it); the two limiter errors are covered by the host tests.
