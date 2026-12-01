# ThreadTable::reap

Function ID: CS-a59 (domain CS)

## Tier 1: Beginner

Reaps a destroyed thread's slot: the slot returns to the free list, the generation advances by one, and the identifier stops resolving forever. Returns the freed slot index.

## Tier 2: Silicon Reality

O(1): identifier resolution, one state check, one masked generation advance (wrapping_add then 48-bit mask), one free-list push, one counter decrement. After 2^48 reaps of one slot the generation wraps to zero and a pre-wrap identifier with generation zero can alias (declared residual, threat class TM-3).

## Silent Failure Checklist

1. Fallbacks: none; reap frees exactly the named slot or refuses.
2. Truncation: the generation is masked to the 48-bit encoding field.
3. Wrapping: the generation wraps at 2^48 reaps of one slot (declared bound; the residual is documented, not hidden).
4. Error codes: InvalidTid/TidEmpty/StaleTid from resolution, IllegalTransition when the thread is not Reaped (destroy first, by design).
