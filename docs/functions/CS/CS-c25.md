# test_forged_pid_fails_closed

Function ID: CS-c25 (domain CS)

## Tier 1: Beginner

A test that forged identifiers (out of range, stale, empty slot) fail closed with typed classifications and no state change.

## Tier 2: Silicon Reality

Three forged identifiers exercise the three validation arms on lookup and transition; the complete state witness must be unchanged after every rejection, pinning fail-closed classification and transactionality together.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: the stale case uses wrapping_add(1), mirroring the TM-3 adversary.
4. Error codes: InvalidPid, PidEmpty, or StalePid; the live process must survive every attempt.
