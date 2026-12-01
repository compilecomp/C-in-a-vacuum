# ThreadTable::spawn

Function ID: CS-a52 (domain CS)

## Tier 1: Beginner

Creates a thread in the Embryo state over a validated stack, an owning process id, and a CPU affinity mask, and returns the new thread identifier.

## Tier 2: Silicon Reality

O(1): one free-list pop and twelve field stores in total: ten slot fields, the free-list head, and the accounting increment. The stack invariants hold by type (ThreadStack validates at its own construction), so spawn revalidates nothing. Zero owner or zero affinity is refused; a full table reports TableFull with state unchanged.

## Silent Failure Checklist

1. Fallbacks: none; a refused spawn allocates nothing.
2. Truncation: the slot index is u16 by the encoding ceiling validated at table construction.
3. Wrapping: none; the generation is read from the slot, not computed.
4. Error codes: InvalidArgument for zero owner or zero affinity, TableFull when no slot is free.
