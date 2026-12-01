# civ-exn Kani proof_panic_record_total

Function ID: CS-b41 (domain CS)

## Tier 1: Beginner

The Kani harness that proves the panic record is total and correctly
packed: for every u8 vector, every verdict, and both nesting values,
for_fault returns a record without panicking; the detail token carries
exactly the vector in bits 0..7 and the nested flag in bit 16; the
page-fault context sets the presence flag in bit 17; the machine-check and
double-fault vectors map to their reasons; reserved vectors map to
CorruptState; and a non-fatal verdict fails closed to CorruptState.

## Tier 2: Silicon Reality

The harness builds a symbolic vector, a symbolic nesting flag, and a
four-way symbolic verdict selector (all four verdicts, including the two
the policy itself never produces, so the recorder's total mapping is
proven over its whole input domain), constructs the context through the
validated constructor (proving the out-of-range refusal arm), and asserts
the token layout and the reason table; a second symbolic page-fault
context with a symbolic error code covers the presence flag. The unwind
bound is 8; for_fault is constant work. The proof discharges the
crash-recorder integration obligation of design.md 17.2: every fatal
outcome maps to a bounded record, the misuse arm (a delivery verdict
reaching the recorder) is recorded as CorruptState rather than dropped,
and the token ABI (vector, verdict discriminant, nested flag, presence
flag) is machine-checked against the published constants. The host test
test_panic_record_mapping_and_detail pins the same mapping for regression
runs without Kani.

## Silent Failure Checklist

1. Fallbacks: none; every input produces a record; the fail-closed CorruptState arm is proven for non-fatal verdicts and unvalidated vectors.
2. Truncation: the token fields are the declared 8-bit and single-bit fields of the published ABI; the proof checks the vector field exactly.
3. Wrapping: none; the token is built with masked OR operations.
4. Error codes: none from for_fault; the misuse signal is the CorruptState reason, which the harness asserts.
