# test_fifo_order_same_deadline

Function ID: CS-c96 (domain CS)

## Tier 1: Beginner

Checks what happens when four timers share one deadline: all four fire together in one tick, in exactly the order they were scheduled, filling the results buffer; a following tick fires nothing. The shared slot holds exactly four timers, which is the wheel's per-slot capacity.

## Tier 2: Silicon Reality

Four same-deadline schedules fill one level-zero slot ring to capacity (FULL_RING = SLOT_RING = 4); the single on_tick that reaches the deadline reports count 4 with the four records asserted in schedule order by identifier and callback token, which is the FIFO ring discipline a mid-ring removal or a wrong head advance would break. The batch bound is the exact per-tick maximum by construction (all due timers share the one visited level-zero slot ring, whose capacity is FIRE_CAPACITY = 4), so the output buffer sized at FIRE_CAPACITY is neither over- nor under-provisioned; the post-batch tick asserts zero residual fires (no stuck entries, no double fire of the drained ring). The rearm flag is not asserted here (all are one-shots); periodic batches and the capacity-refusing arm are test CS-c97.

## Silent Failure Checklist

1. Fallbacks: none; the batch reports every due timer or the count assertion fails.
2. Truncation: none; the buffer is exactly FIRE_CAPACITY records and the count is compared against it.
3. Wrapping: none exercised (near-zero window); the ring indices reduce modulo SLOT_RING by the metadata arithmetic.
4. Error codes: none expected (the capacity refusal for a fifth same-slot timer is test CS-c99); an unexpected typed failure fails the test.
