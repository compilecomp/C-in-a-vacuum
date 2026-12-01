# test_forged_tids_fail_closed

Function ID: CS-c38 (domain CS)

## Tier 1: Beginner

Checks that forged identifiers (out-of-range index, high-bits forgery, stale generation in both directions, empty slot) fail closed across lookup and four mutating operations, with byte-identical state.

## Tier 2: Silicon Reality

O(1) per forged identifier over a four-slot table with one live thread: six forged values each pushed through lookup, block, cancel, set_affinity, and tls_set, with a snapshot comparison after every identifier proving none of the refusals mutated the table.

## Silent Failure Checklist

1. Fallbacks: none; every forged identifier is asserted to a typed classification.
2. Truncation: the high-bits forgery (raw u64::MAX) decodes to the maximal fields and is refused by resolution, not by decoding.
3. Wrapping: the generation probes use wrapping_add and wrapping_sub around the live generation.
4. Error codes: InvalidTid, TidEmpty, StaleTid across all five operations.
