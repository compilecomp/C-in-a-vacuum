# ProcessTable::new

Function ID: CS-c02 (domain CS)

## Tier 1: Beginner

Builds a process table over caller-provided memory, initializing every slot to the empty value and chaining the free list.

## Tier 2: Silicon Reality

O(capacity) single pass fusing slot initialization with the reverse-order free-chain build (one write per slot) plus O(1) validation; zero-length or over-u32::MAX backing is rejected with InvalidArgument. Caller memory never surfaces as a live process.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: the u32 slot-index ceiling is validated at construction.
3. Wrapping: none.
4. Error codes: InvalidArgument for a zero-length or over-ceiling backing store.
