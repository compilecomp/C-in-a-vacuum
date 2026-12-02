# civ-boot test_segment_load_copies_file_bytes_and_zeroes_the_tail

Function ID: CS-d11 (domain CS)

## Tier 1: Beginner

Pins the placed content byte for byte: a segment with a four-byte file size and a twelve-byte memory size must place exactly the four payload bytes followed by eight zeros; a null header must be skipped; and an empty (zero-memory-size) segment must place nothing and leave the destination untouched. The result record's top and placed count are asserted exactly.

## Tier 2: Silicon Reality

O(1) test runtime: two image constructions, two loads, and two linear destination scans (payload equality then zero equality over the tail window); the empty-segment arm reuses the sentinel witness to prove the copy of nothing writes nothing.

## Silent Failure Checklist

1. Fallbacks: none; placement content is asserted, not assumed.
2. Truncation: the file-size-below-memory-size window is the scenario's target (copy plus tail).
3. Wrapping: none exercised.
4. Error codes: none expected on the happy-path arms; any error fails the scenario.
