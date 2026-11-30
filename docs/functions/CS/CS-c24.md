# test_destroy_closes_pid

Function ID: CS-c24 (domain CS)

## Tier 1: Beginner

A test that destroy closes the identifier permanently and slot reuse carries an advanced generation.

## Tier 2: Silicon Reality

Destroy requires the Terminated state; after destroy the identifier classifies as PidEmpty, and reuse of the same slot yields a new generation so the old identifier classifies as StalePid, mirroring the capability table's revocation mechanism.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: generation advance is wrapping with the documented TM-3 residual.
4. Error codes: IllegalTransition for destroying a live process; PidEmpty then StalePid across reuse.
