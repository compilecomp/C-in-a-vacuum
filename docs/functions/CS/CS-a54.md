# ThreadTable::block

Function ID: CS-a54 (domain CS)

## Tier 1: Beginner

Blocks a running thread on a wait reason, saves its register-context token, and counts the block. A thread that is not running is refused.

## Tier 2: Silicon Reality

O(1): identifier resolution, one predicate call, one checked add on the table's context counter, one saturating add on the block count, two field writes. The reason travels inside the state, so the blocked cause is part of the lifecycle fact. The capture precedes the state write, so a failed capture leaves the entry unchanged.

## Silent Failure Checklist

1. Fallbacks: none; block either lands the full mutation or nothing.
2. Truncation: none; the reason is stored as the closed enumeration value.
3. Wrapping: block_count saturates at u64::MAX (declared bound); the context counter is checked and returns AccountingOverflow rather than wrapping.
4. Error codes: InvalidTid/TidEmpty/StaleTid from resolution, IllegalTransition when not Running, AccountingOverflow on counter exhaustion.
