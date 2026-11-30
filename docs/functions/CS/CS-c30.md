# test_table_initializes_backing

Function ID: CS-c30 (domain CS)

## Tier 1: Beginner

A test that reused backing memory never surfaces as a live process.

## Tier 2: Silicon Reality

A backing store that held four live processes is rewrapped as a fresh table; the fresh table must report zero allocated of capacity four, discharging the no-phantom-process obligation for caller-supplied memory.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: none; the fresh state is asserted directly.
