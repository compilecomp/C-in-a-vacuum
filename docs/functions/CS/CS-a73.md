# TicketLock::release

Function ID: CS-a73 (domain CS)

## Tier 1: Beginner

Hands the critical section to the next ticket by advancing the now-serving counter by one. If no ticket is outstanding (the lock is not held), the call refuses with a typed error and the counters do not move.

## Tier 2: Silicon Reality

O(1): one comparison, one guarded increment; allocation-free. The linearization point is the now_serving increment (the service transition); the intended x86-64 mapping is LOCK XADD on the service counter (LOCK INC suffices where the released value is not consumed; lock debugging consumes it, design.md 3.5). Modeled memory-ordering contract: Release; the releasing thread's critical-section writes happen-before the successor's observation of the advanced counter, which is the handoff edge mutual exclusion depends on. The guard (now_serving < next_ticket) is what keeps the service counter from ever exceeding the allocation counter, and it makes the increment overflow-free (now_serving is strictly below u32::MAX on the success path); both properties are pinned by harness CS-b22 after every operation of a bounded symbolic sequence.

## Silent Failure Checklist

1. Fallbacks: none; a holder-less release is refused, never converted into a silent no-op.
2. Truncation: none; the counter advance is exactly one.
3. Wrapping: now_serving never wraps; the guard bounds it above by next_ticket <= u32::MAX (harness CS-b22).
4. Error codes: NotHeld when now_serving == next_ticket, state unchanged (test_ticket_lock_release_without_hold).
