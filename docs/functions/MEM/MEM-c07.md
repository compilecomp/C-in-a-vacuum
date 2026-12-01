# test_config_validation_matrix

Function ID: MEM-c07 (domain MEM)

## Tier 1: Beginner

A test that walks the full configuration and construction validation matrix: misaligned, zero, and oversized object sizes, zero capacity, the handle-encoding ceiling, exact backing and metadata lengths in both directions, overflow-shaped required lengths, every error message, and the byte primitive's own error arms hit directly.

## Tier 2: Silicon Reality

Deterministic matrix over seven invalid sizes, both valid boundaries, the u32 capacity ceiling on both sides, five slice-length mismatches, and the 512-times-u32::MAX product that exists as a value on 64-bit hosts but never as a slice. Display strings are compared against the fixed message table so the taxonomy stays nameable at call sites, and the SlotBytes reader and writer are driven directly into their Overflow arm (an offset past the usize domain) and their InvalidArgument arm (an eight-byte window crossing the slice end, asserted to store nothing), which is the only reachable Overflow path in the crate on 64-bit hosts. The Kani construction harness MEM-b11 covers the same predicate symbolically within its bound.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: the overflow-shaped case asserts the typed classification instead of a wrapped length.
3. Wrapping: checked paths only; no test input can wrap the product into acceptance.
4. Error codes: InvalidArgument, BackingMismatch are the only acceptable classifications for the invalid matrix.
