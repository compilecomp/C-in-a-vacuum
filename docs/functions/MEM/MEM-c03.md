# test_map_unmap_protect_transactional

Function ID: MEM-c03 (domain MEM)

## Tier 1: Beginner

Unit test: the 4 KiB transactional suite. A double map is refused with every backing word unchanged, unmap and protect of absent pages are classified, the map/unmap and protect round-trips are exact with accounting returning to baseline, and the two-pages-in-one-table branch keeps intermediates allocated until the last leaf goes away.

## Tier 2: Silicon Reality

Transactionality is observed by full-backing snapshots (4096 words for the standard arena), which catches any write a refused operation performs, not just accounting drift. The exactly-one-event accounting is asserted after protect and after unmap (one event per completed mutation), and the final invariant allocates plus frees equals the total after the whole sequence. The second half maps two pages into one page table and unmaps them one at a time, pinning the branch where one remaining leaf must keep PT, PD, and PDPT allocated and the second unmap releases all three.

## Silent Failure Checklist

1. Fallbacks: n/a; test artifact.
2. Truncation: unmap and protect return the exact decoded pairs, pinning the codec through the operations.
3. Wrapping: the accounting invariant is asserted against the fixed table total.
4. Error codes: DoubleMap, NotMapped pinned; the mapping stays queryable after each refusal.
