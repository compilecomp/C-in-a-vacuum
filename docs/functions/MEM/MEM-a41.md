# SlabConfig::new

Function ID: MEM-a41 (domain MEM)

## Tier 1: Beginner

Builds a slab configuration from an object size, a slot capacity, and the two security flags, validating every field and returning the value or a typed error.

## Tier 2: Silicon Reality

O(1) validation: five comparisons against named constants (8-byte alignment multiple, 16..=512 byte range, nonzero capacity, u32 handle-encoding ceiling). The constructor is a const fn, so static slab layouts can discharge validation at compile time. No multiplication happens here; the object-size-times-capacity product is checked later at slab construction with checked u64 widening, so absurd usize arguments cannot wrap anywhere on the path.

## Silent Failure Checklist

1. Fallbacks: none; a rejected configuration returns InvalidArgument and constructs nothing.
2. Truncation: capacity above the u32 ceiling is rejected instead of silently narrowing into handle packing later.
3. Wrapping: none at this stage; the only arithmetic on the pair is the checked product at slab construction.
4. Error codes: InvalidArgument for every listed violation; pinned by test_config_validation_matrix and Kani harness MEM-b11.
