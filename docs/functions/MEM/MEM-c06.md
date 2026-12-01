# test_tlb_ring_matrix

Function ID: MEM-c06 (domain MEM)

## Tier 1: Beginner

Unit test: the TLB ring suite. A fresh ring is empty at generation zero, mapping queues nothing, each unmap and protect queues exactly one event with the right reason, drains are FIFO with one generation bump per non-empty drain only, an undersized buffer drains nothing, and a full ring aborts an unmap with byte-identical state until a drain frees the ring.

## Tier 2: Silicon Reality

The generation discipline is pinned at exact values through four non-empty drains, with an interleaved empty drain asserted not to bump (a no-op drain completes no shootdown batch). The ring-full family maps 17 pages into one page table (the ring capacity plus one), unmaps 16 to fill the ring exactly, and asserts the 17th unmap fails with TlbFull while a full-backing snapshot stays byte-identical and the page stays mapped; after draining the 16 events in FIFO order the blocked unmap succeeds, which is the transactional fail-closed contract end to end. The LargePage reason is pinned by unmapping a 2 MiB leaf after the 4 KiB families.

## Silent Failure Checklist

1. Fallbacks: n/a; test artifact.
2. Truncation: the undersized-buffer refusal pins that a batch is never partially drained.
3. Wrapping: pending counts asserted at every step; generation at exact monotonically increasing values.
4. Error codes: InvalidArgument (short buffer) and TlbFull (ring-full abort) pinned with state-preservation assertions.
