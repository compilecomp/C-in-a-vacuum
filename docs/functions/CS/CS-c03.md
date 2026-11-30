# ProcessTable::create

Function ID: CS-c03 (domain CS)

## Tier 1: Beginner

Creates a process in the Ready state with credentials and a handle salt, and returns its opaque identifier.

## Tier 2: Silicon Reality

O(1): one free-list pop, six field writes, one accounting update; the lower bound for creating one process. A zero handle salt is rejected because export under a zero salt would be the identity and silently disable cross-process isolation (standards 66.1). Salt entropy is caller-supplied kernel entropy until the hardware RNG interface (design.md 1.1.26) exists; the bounded model treats it as symbolic.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: InvalidArgument for a zero salt; TableFull when no slot is free.
