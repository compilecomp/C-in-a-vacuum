# test_size_class_boundary_matrix

Function ID: MEM-c12 (domain MEM)

## Tier 1: Beginner

A test that pins the size-class boundary matrix (0, 8, 9, 2048, 2049, and every class edge), the index-to-size mapping, and the minimality of every accepted class.

## Tier 2: Silicon Reality

The boundary set covers zero, the bottom, the first interior, the top, and just above the top; the class loop walks all nine classes asserting exact index and size in both directions plus the down-map at each class boundary; a full 1..=2048 walk asserts every request maps to a class whose size covers it and is minimal (half the size below the request, except the minimum class). Kani harness MEM-b12 covers the same predicate over the full request space.

## Silent Failure Checklist

1. Fallbacks: none; clamping would fail the minimality assertion.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: ZeroSizedRequest and RequestTooLarge are the only legal rejections.
