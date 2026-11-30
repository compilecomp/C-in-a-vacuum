# ProcessTable::exit

Function ID: CS-c05 (domain CS)

## Tier 1: Beginner

Terminates a process and records its exit status.

## Tier 2: Silicon Reality

O(1): one transition call plus one status write; the status write happens only after the transition succeeds, so a refused exit never records a status (standards 66.7 forgotten cleanup).

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: inherits transition's classification plus IllegalTransition for an already-terminated process.
