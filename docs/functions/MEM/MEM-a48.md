# SizeClassTable::object_size_for_class

Function ID: MEM-a48 (domain MEM)

## Tier 1: Beginner

Maps a class index to its power-of-two object size in bytes, or a typed error for out-of-range indices.

## Tier 2: Silicon Reality

O(1): one comparison against CLASS_COUNT and one shift of MIN_CLASS_SIZE. The guard bounds the shift to at most eight, so the result is always a documented class size in 8..=2048. Const function, so slab geometry for a fixed class is computable at compile time.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: the usize result fits any host usize because 2048 is far below the domain.
3. Wrapping: the shift is guarded by the index check, so no oversized shift is reachable.
4. Error codes: InvalidArgument for indices at or above CLASS_COUNT; pinned by test_size_class_boundary_matrix.
