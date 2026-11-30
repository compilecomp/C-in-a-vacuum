# test_pid_roundtrip_encoding

Function ID: CS-c21 (domain CS)

## Tier 1: Beginner

A test that the identifier packing round-trips at known bit patterns.

## Tier 2: Silicon Reality

Pins the slot/generation encoding (low 32 / high 32) and the from_raw constructor in one place so forgery resistance has a stable target.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: none; total encoding by design.
