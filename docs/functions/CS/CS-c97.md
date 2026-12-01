# test_periodic_rearm_exact_and_drop_counted

Function ID: CS-c97 (domain CS)

## Tier 1: Beginner

Checks repeating timers: a timer with period 3 fires at ticks 3, 6, and 9 exactly, always reporting that it re-armed, keeping the same id; cancelling it stops all further fires. Then the failure side: when four periodic timers fire at once but their re-arm target slot is already occupied, the first three re-arm and the fourth is reported as not re-armed and counted in the dropped-entry counter - nothing is lost silently.

## Tier 2: Silicon Reality

The exact-multiple arm drives to tick 9 and asserts the (tick, record) sequence 3/6/9 with a stable identifier and rearmed true throughout, then cancels and asserts zero further fires (cancellation beats re-arm). The drop arm pre-loads a blocker one-shot at deadline 8 and four periodics at deadline 5: at tick 5 the four fire in FIFO order, the first three re-arm into the free level-zero slots, and the fourth's re-arm target ring is full, so its record reports rearmed false, overflow_drops advances to 1, and the population stays at 4 (the blocker plus three re-armed periodicals). Driving to tick 8 then asserts the blocker and the three surviving periodics fire exactly once each and the dropped fourth fires never - the per-record rearmed flag and the pollable counter are the two visible signals of the one non-transactional failure class (the mid-tick drop cannot be rolled back; ticket CEP-117 removes the path with a spill area). The periodic exactness over symbolic periods is harness CS-b44.

## Silent Failure Checklist

1. Fallbacks: none; a dropped re-arm is reported on its record and counted, never silently lost.
2. Truncation: none; fire ticks, identifiers, and counts are compared whole.
3. Wrapping: the re-arm deadline is deadline + period with a checked add and a clamp to the fire tick, so no past re-arm can occur (the drop arm is capacity, not arithmetic).
4. Error codes: no typed error on the tick path by design; the drop surfaces as rearmed = false plus overflow_drops, and the cancelled-timer arm asserts Ok(()) then no fires.
