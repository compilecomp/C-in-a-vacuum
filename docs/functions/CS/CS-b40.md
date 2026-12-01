# civ-exn Kani proof_counters_bounded

Function ID: CS-b40 (domain CS)

## Tier 1: Beginner

The Kani harness that proves the fault-storm bound: for any u64 token,
recording never lets the count exceed EXCEPTION_LIMIT; exactly sixteen
records succeed; the next refuses with TooManyFaults and leaves the count
unchanged; reset frees the slot and reads zero; and the first record after
reset succeeds at count one.

## Tier 2: Silicon Reality

The harness drives one symbolic token (any u64 value, so zero, one, the
maximum, and every pattern in between are covered) over a two-slot
backing: a loop of seventeen record calls (sixteen successes and the
seventeenth refusal), then the transactional-refusal check, the reset, and
the fresh record. The unwind bound is 64, which covers the drive loop and
the per-record linear scans. The property is the mechanical form of the
livelock guard of design.md 3.7 and 17.1: the bound, the transactional
refusal, and the reset semantics are proven, not documented hopes. The
registry's only arithmetic (the guarded increment) is inside the proof, so
no overflow path exists anywhere in the reachable space. The scope is
bounded per the registry entry: one token, two slots, one drive, one
reset; the multi-token and registry-full behaviors are pinned by the host
tests test_counters_limit_storm_and_transactional and
test_counters_any_token_accepted.

## Silent Failure Checklist

1. Fallbacks: none; every record either increments or refuses with a typed error; the refusal count is asserted to be exactly one.
2. Truncation: none; counts are u16 with a limit of 16.
3. Wrapping: none; the guarded increment saturates at the limit, and the proof asserts the count never exceeds it.
4. Error codes: the proof pins that TooManyFaults is the only refusal a live token can produce in the drive loop.
