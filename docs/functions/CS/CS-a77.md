# WaitQueue::wake_n

Function ID: CS-a77 (domain CS)

## Tier 1: Beginner

Wakes up to n waiting threads, oldest first, writing their ids into a buffer you supply, and returns how many were woken. The buffer must have room for n entries or the call fails with a typed error and wakes nobody.

## Tier 2: Silicon Reality

O(n): one ring step (read head slot, advance head, decrement count) per woken waiter; allocation-free; the wake count is min(n, queue length). The linearization point is the sequence of head advances with the count decrement; the intended x86-64 mapping is plain loads and stores inside the owning primitive's critical section (the wait queue is a passive structure guarded by the mutex or lock that owns it; no atomic instruction of its own, ticket CEP-96). Modeled memory-ordering contract: ordering is inherited from the enclosing critical section's Release/Acquire edge. FIFO order is the property: the woken ids are exactly the front n of the live ring, proved against an independent mirror over bounded symbolic sequences by harness CS-b24. The undersized-buffer refusal is deliberate fail-closed behavior: silently truncating the wake set would drop waiters (a lost wakeup by another name), which standards chapter 66 classifies as a silent failure.

## Silent Failure Checklist

1. Fallbacks: none; a short buffer is refused, never partially drained.
2. Truncation: none in the queue; only min(n, length) entries are written and the exact count is returned.
3. Wrapping: the ring head wraps modulo capacity only on paths where capacity is at least one (guarded by count > 0), and the ring arithmetic stays within usize for any real slice.
4. Error codes: InvalidArgument when woken.len() < n, waking nothing; Ok(k) with k = min(n, length) otherwise (test_wait_queue_duplicate_push_and_wake_bounds).
