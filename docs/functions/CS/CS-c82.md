# civ-exn test_classify_total_and_boundary

Function ID: CS-c82 (domain CS)

## Tier 1: Beginner

The host sweep over all 256 u8 values: every vector below 32 classifies,
every vector from 32 up fails closed with VectorOutOfRange (including
u8::MAX), a set of representative vectors pins their classes (divide error
is a fault, NMI is an interrupt, double fault and machine check are
aborts, VMM communication is a fault, security is an abort, vector 31 is
reserved), and classify is deterministic across two calls.

## Tier 2: Silicon Reality

The test is the regression mirror of Kani harness CS-b37: the same
totality and boundary properties, executed on the host in milliseconds
without Kani, so a table edit that breaks the boundary or a class flip
fails the ordinary test run. The representatives cover all five classes
and both edges of the reserved ranges. The pinned classes are the model's
record of Intel 64 and IA-32 Architectures Software Developer's Manual,
Volume 3, Chapter 6, "Interrupts and Exceptions" (with machine check per
Volume 3, Chapter 15, "Machine-Check Architecture"); a disagreement
between this table and the const table in the crate fails the assertions
here and in test_vector_constants_pinned.

## Silent Failure Checklist

1. Fallbacks: none; the sweep asserts every value in both ranges; no value is skipped.
2. Truncation: none; the full u8 range is covered.
3. Wrapping: none; the sweep increments an index, never the classified value.
4. Error codes: VectorOutOfRange asserted for every value at or above the boundary.
