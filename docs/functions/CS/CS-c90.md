# civ-exn test_counters_any_token_accepted

Function ID: CS-c90 (domain CS)

## Tier 1: Beginner

The token-shape and construction matrix: mismatched backing lengths and
empty backings refuse with InvalidArgument; a dirty backing (garbage
tokens, counts pre-filled with the limit) constructs a registry where
nothing is live, proving construction zeroing; the tokens zero, one, and
u64::MAX all register and track independent counts; resetting one token
frees only it; and the freed slot serves a new token.

## Tier 2: Silicon Reality

Thread tokens are untrusted opaque identifiers; Kani harness CS-b40
makes them fully symbolic, and this host matrix pins the extreme shapes
(zero, one, the maximum) plus the independence of live slots, which the
single-token symbolic proof does not cover. The zeroing proof is the
security property of the constructor: garbage in the caller's count array
would otherwise create phantom live slots that match garbage tokens; the
dirty-backing scenario asserts the garbage token reads zero after
construction. The reset-isolation assertion (resetting one token leaves
the others untouched) pins that the free-iff-count-zero invariant never
lets one slot's lifecycle disturb another. The token values here
deliberately include the shapes a caller might suspect are special-cased;
none are.

## Silent Failure Checklist

1. Fallbacks: none; every shape either registers or refuses for the structural reasons asserted.
2. Truncation: none; tokens are u64 stored whole.
3. Wrapping: none; counts increment under the limit guard.
4. Error codes: InvalidArgument for the two malformed backings; all other operations succeed by construction of the scenario.
