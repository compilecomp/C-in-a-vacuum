# ProcessTable::destroy

Function ID: CS-c06 (domain CS)

## Tier 1: Beginner

Frees a terminated process's slot so its identifier never resolves again, and returns the slot index.

## Tier 2: Silicon Reality

O(1): three identifier checks, one terminated-state check, one generation advance, one free-list push; mirrors the capability table's revocation contract, including the same u32 generation-wrap residual recorded in TM-3. Only terminated processes are destroyable; destroying a live process requires exit first, by design.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: generation uses wrapping_add; the wrap residual is documented (Law 2), not hidden.
4. Error codes: InvalidPid, PidEmpty, StalePid, IllegalTransition for a live process.
