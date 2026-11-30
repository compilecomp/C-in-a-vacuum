# test_find_zero_run_fused_matches_reference

Function ID: MEM-a24 (domain MEM)

## Tier 1: Beginner

A test that runs the fused run search and a naive one-bit-at-a-time first-fit reference over adversarial patterns, many run lengths, and many windows, and requires the same lowest origin every time.

## Tier 2: Silicon Reality

The reference reads bits individually through the public get only, so no crate scan logic is reused; the matrix spans one- to four-word bitmaps, run lengths doubling from 1 to 64, origins stepped by 5 and limits by 13 (co-prime steps so boundary alignments vary). The Kani harness MEM-a21h covers the same property over symbolic single-word states, so the matrix's multi-word coverage is the deliberate complement.

## Silent Failure Checklist

1. Fallbacks: none; both scans run on the same backing store per case.
2. Truncation: origins beyond limit - run_len are excluded by the reference loop condition, mirroring the implementation contract.
3. Wrapping: the co-prime step sizes cannot wrap past the per-case capacity clamp.
4. Error codes: any expect failure aborts the test; divergence prints the failing from/run_len/limit triple.
