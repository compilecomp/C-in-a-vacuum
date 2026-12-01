# RunQueue::steal_highest

Function ID: CS-a68 (domain CS)

## Tier 1: Beginner

Takes exactly one thread for another CPU: the best thread this queue holds (the front of the highest-priority non-empty level). The threads left behind keep their order. An empty queue yields None.

## Tier 2: Silicon Reality

The selection shares the single pop_highest path with dequeue: O(PRIORITY_LEVELS) occupancy scan (16 u16 loads worst case) plus an O(1) ring pop (one modulo-reduced load, one clearing store, head advance modulo 64, one saturating counter decrement). One call removes exactly one entry; a balancer cannot drain a source queue in one operation. Cross-queue serialization (this queue plus the destination) is the caller's contract under the design.md 3.5 synchronization increment.

## Silent Failure Checklist

1. Fallbacks: none; empty queues return None rather than a placeholder identifier.
2. Truncation: none; the removed identifier is the stored u64, compared exactly.
3. Wrapping: the head advance wraps by explicit modulo CAPACITY_PER_LEVEL; the counter saturates downward.
4. Error codes: none; the function is total by design. Exactness of the single removal is pinned by test_steal_exactness_transactionality_watermark; the registered dominance check is Kani harness CS-b18 (RUN RESOURCE-LIMITED in the recorded central run), whose concrete complement is test_drain_is_strict_priority_order.
