# ProcessTable::export_handle

Function ID: CS-c07 (domain CS)

## Tier 1: Beginner

Encodes a capability handle under a live process's handle salt for crossing the process boundary.

## Tier 2: Silicon Reality

O(1): three identifier checks and one XOR mask; one masking operation is the information-theoretic lower bound for domain separation of one value under one salt. The export path is the only sanctioned way a handle crosses a process boundary; the mask is as strong as the salt's entropy (declared assumption: kernel entropy, design.md 1.1.26 pending).

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: the XOR mask is a bijection; no bits are lost.
4. Error codes: InvalidPid, PidEmpty, StalePid, NoSalt for a saltless process.
