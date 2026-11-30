# ProcessState Display

Function ID: CS-c01 (domain CS)

## Tier 1: Beginner

Renders a lifecycle state as a short fixed name.

## Tier 2: Silicon Reality

One fixed string per variant, no allocation, no formatting machinery (standards 25.3.1); the five names are pinned by test_process_state_display.

## Silent Failure Checklist

1. Fallbacks: none; total over all variants.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: a formatting failure surfaces as the formatter's error, never a panic.
