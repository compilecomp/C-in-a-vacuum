# civ-exn Kani proof_classification_total

Function ID: CS-b37 (domain CS)

## Tier 1: Beginner

The Kani harness that proves the vector classification is total: for
every one of the 256 possible u8 values, classify returns without
panicking; every value below 32 returns a class from the closed set; every
value at or above 32 returns exactly the VectorOutOfRange error; and
calling classify twice on the same value returns the same answer.

## Tier 2: Silicon Reality

The harness builds one symbolic u8 with kani::any (the full range, so
the fail-closed arm is inside the proof, not assumed away) and asserts the
Ok and Err arms plus determinism. The unwind bound is 8, which covers the
classify body; there are no loops. The architectural facts being routed
(fault versus trap versus abort versus interrupt versus reserved over
vectors 0..31) follow Intel 64 and IA-32 Architectures Software Developer's
Manual, Volume 3, Chapter 6, "Interrupts and Exceptions"; the proof
discharges the mechanical obligation (totality, panic freedom, exact
boundary), not the architectural facts, which are recorded as model
assumptions. The proof runs against the exact shipped source with no
abstract model, and its scope is bounded per the registry entry: a single
call, no operation sequences. The host sweep
test_classify_total_and_boundary mirrors the property for regression runs
without Kani.

## Silent Failure Checklist

1. Fallbacks: none; the harness asserts every arm; a missing arm is a failed proof, not a silent pass.
2. Truncation: none; the symbolic input is the full u8 range.
3. Wrapping: none; classify performs no arithmetic.
4. Error codes: the proof pins that VectorOutOfRange is the only refusal variant classify can produce.
