# test_export_import_fail_closed

Function ID: CS-c27 (domain CS)

## Tier 1: Beginner

A test that export and import reject destroyed and forged identifiers with typed classifications.

## Tier 2: Silicon Reality

A destroyed process fails export with PidEmpty; a stale-generation forged identifier fails export and import with StalePid; a live process's export succeeds, pinning the fail-closed discipline of the transfer paths.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: PidEmpty for destroyed processes; StalePid for forged generations; NoSalt exists as the defensive classification.
