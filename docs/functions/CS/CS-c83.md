# civ-exn test_vector_constants_pinned

Function ID: CS-c83 (domain CS)

## Tier 1: Beginner

The pin of the entire named-constant surface: all 32 vector constants
(the reserved 15, 22 through 27, and 31 included) equal their table index,
classify on each returns the class recorded in the pinned table, the
table length equals VECTOR_BOUND, and the deliverable-class predicate is
true exactly for fault and trap.

## Tier 2: Silicon Reality

A drifted vector constant (double fault defined as 9 instead of 8, for
example) would silently reroute every double fault into the
coprocessor-segment-overrun handler; the index assertion makes that
impossible to miss, and the class assertion keeps the named constants and
the const classification table in agreement, which is the single-source
property the policy depends on. The test also pins the deliverable
predicate (fault and trap deliver; abort, interrupt, and reserved never
do), which is the input classification of the user delivery path. This
test guards the architecture facts the crate encodes from Intel 64 and
IA-32 Architectures Software Developer's Manual, Volume 3, Chapter 6,
"Interrupts and Exceptions".

## Silent Failure Checklist

1. Fallbacks: none; every constant is asserted against its index and class.
2. Truncation: none; all 32 entries are pinned.
3. Wrapping: none; index arithmetic on the test side only.
4. Error codes: none; every pinned vector is in range by construction.
