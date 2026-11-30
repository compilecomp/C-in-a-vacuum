# test_salt_isolates_processes

Function ID: CS-c26 (domain CS)

## Tier 1: Beginner

A test that export/import round-trips exactly under the same salt and never reproduces the handle under a different salt.

## Tier 2: Silicon Reality

Two processes with complementary nonzero salts; the same-salt round-trip is exact and the cross-salt import differs, pinning the isolation property the Kani harness CS-c13 proves over the full symbolic space.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: complementary masks make the XOR argument exact.
4. Error codes: none; both processes are live and salted.
