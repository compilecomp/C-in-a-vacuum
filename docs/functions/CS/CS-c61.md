# test_wait_queue_fifo_wrap_and_exhaustion

Function ID: CS-c61 (domain CS)

## Tier 1: Beginner

A test that drives the queue's ring buffer around its wrap point: fill to capacity, pop the front two, push two more (wrapping the ring), refuse a third push at capacity, then drain everything and check the order is still exactly arrival order.

## Tier 2: Silicon Reality

Six distinct ids through a 4-slot ring: the two pops advance the head to slot 2 (the live ring then holds slots 2 and 3), and the two pushes wrap past the occupied slots to write the vacated slots 0 and 1 (the tail modulo arithmetic), the capacity refusal is asserted at the refilled state, and the wake_n drain returns the four queued ids in arrival order (ids 2 through 5 of the sequence), which is the property a wrong modulo or head advance would break. The empty-queue arms (pop_front None, wake_n zero) and the post-drain reuse pin the vacated slots' semantics; the FIFO proof over symbolic sequences is harness CS-b24.

## Silent Failure Checklist

1. Fallbacks: none; the capacity refusal is typed, not a silent overwrite of a queued waiter.
2. Truncation: none; the drain comparison covers every queued id.
3. Wrapping: the ring head wraps modulo capacity on exactly the guarded paths; the order assertions would fail on a mis-guarded wrap.
4. Error codes: QueueFull at the refilled capacity; pop and wake on the empty queue are legal non-errors (None and zero); anything else fails the test.
