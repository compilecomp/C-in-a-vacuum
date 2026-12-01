# RunQueue::demote

Function ID: CS-a65 (domain CS)

## Tier 1: Beginner

Moves one waiting thread one level down, to the back of the lower level's line; everyone left in the old line keeps their relative order. A thread already at the bottom level re-enters at the back of the bottom line (round-robin). An identifier that is not waiting fails closed.

## Tier 2: Silicon Reality

O(PRIORITY_LEVELS * CAPACITY_PER_LEVEL) locate scan (1024 slot reads worst case, the same membership scan as the enqueue duplicate check; ticket CEP-93 tracks the O(1) structure), then an O(len) successor shift inside the source level's region (at most CAPACITY_PER_LEVEL - 1 slot moves), then an O(1) ring push at the destination tail. The destination capacity is checked before any mutation; a bottom-level demotion re-enters the same ring, so its capacity cannot change. The runnable counter is untouched (population preserved).

## Silent Failure Checklist

1. Fallbacks: none; both rejection classes leave the queue byte-identical because the capacity check precedes every mutation.
2. Truncation: none; level and offset indices are usize throughout.
3. Wrapping: shift indices are reduced modulo CAPACITY_PER_LEVEL into the level's owned region; the length update saturates; no panic path.
4. Error codes: NotQueued for an absent identifier, LevelFull for a full destination level; pinned by test_demotion_preserves_membership.
