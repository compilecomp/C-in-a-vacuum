# test_wait_queue_duplicate_push_and_wake_bounds

Function ID: CS-c57 (domain CS)

## Tier 1: Beginner

A test that pushing an id already in the queue fails, pushing onto a full queue fails, wake_n with a count of zero wakes nobody, waking into a too-small buffer fails without waking anybody, and a wake request larger than the queue drains everything in arrival order.

## Tier 2: Silicon Reality

The duplicate and full refusals are asserted with the queue length as witness (and the drain-order comparison at the end witnesses the contents, not just the length); wake_n(0) over a full queue returns zero, wake_n(4) into a 3-entry buffer returns InvalidArgument with the queue untouched (the deliberate fail-closed response to a caller buffer that would silently truncate the wake set), and wake_n(5) (capacity plus one) over 4 waiters returns 4 with the exact arrival order in the buffer. The O(waiters) duplicate scan is the push-side cost the queue documents.

## Silent Failure Checklist

1. Fallbacks: none; a short buffer is refused rather than partially drained.
2. Truncation: none; only min(n, length) entries are written and the exact count is returned.
3. Wrapping: none; the ring is exercised within capacity on these paths (the wrap is covered by test_wait_queue_fifo_wrap_and_exhaustion).
4. Error codes: DuplicateWaiter, QueueFull, and InvalidArgument at the exact boundaries; anything else fails the test.
