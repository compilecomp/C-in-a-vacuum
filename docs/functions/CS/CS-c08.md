# ProcessTable::import_handle

Function ID: CS-c08 (domain CS)

## Tier 1: Beginner

Decodes a raw value under the presenting process's salt into the capability handle it names for that process.

## Tier 2: Silicon Reality

O(1): three identifier checks and one XOR mask; symmetric to export. Import validates the presenter, never the handle: the decoded value's validity remains the capability table's fail-closed lookup, so a cross-process leak decodes to a different value and fails closed at use.

## Silent Failure Checklist

1. Fallbacks: none; unmasking is not authorization.
2. Truncation: none.
3. Wrapping: the XOR mask is a bijection; no bits are lost.
4. Error codes: InvalidPid, PidEmpty, StalePid, NoSalt for a saltless process.
