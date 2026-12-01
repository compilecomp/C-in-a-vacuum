# ThreadTable::new

Function ID: CS-a51 (domain CS)

## Tier 1: Beginner

Builds a thread table over caller-provided memory, initializing every slot to the empty value and chaining the free list. Give it a slice of slots; it returns either a working table or a typed error.

## Tier 2: Silicon Reality

O(capacity) single pass fusing slot initialization with the reverse-order free-chain build (two stores per slot: the whole-entry empty value, then the chain link) plus O(1) validation; zero-length or over-ceiling (65536 slots, the 16-bit slot-index encoding limit) backing is rejected with InvalidArgument. Caller memory never surfaces as a live thread.

## Silent Failure Checklist

1. Fallbacks: none; construction either succeeds or returns an error with no partial state.
2. Truncation: the MAX_TABLE_CAPACITY ceiling is validated at construction so slot indices never truncate in the identifier encoding.
3. Wrapping: none; no arithmetic beyond the two length checks.
4. Error codes: InvalidArgument for a zero-length backing store and for one longer than MAX_TABLE_CAPACITY.
