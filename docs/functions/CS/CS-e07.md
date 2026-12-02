# civ-acpi proof_rsdp_validation_fail_closed

Function ID: CS-e07 (domain CS)

## Tier 1: Beginner

Machine-checked claim over the complete 36-byte root-pointer space: parsing never crashes, and acceptance holds exactly when the signature matches, the revision-selected checksum window sums to zero, and the revision's address conditions hold (the interim revision never accepts). Decoded fields are also checked against the raw bytes.

## Tier 2: Silicon Reality

Bounded model: one fully symbolic 36-byte array, two independent 20- and 36-byte accumulation loops, one three-arm revision dispatch mirrored from the bytes, and per-field equality assertions; unwind bound sixty-four. The acceptance condition is recomputed from raw bytes, not from the parser's own result.

## Silent Failure Checklist

1. Fallbacks: none claimed; the iff is exact.
2. Truncation: the fixed-size image covers both revision forms' windows.
3. Wrapping: both checksum windows use independently recomputed wrapping u8 addition.
4. Error codes: acceptance equivalence plus per-revision address-condition arms (zero RSDT, zero XSDT, interim revision) are each pinned by the iff.
