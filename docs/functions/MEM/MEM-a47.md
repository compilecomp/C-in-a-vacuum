# SizeClassTable::class_index_for_size

Function ID: MEM-a47 (domain MEM)

## Tier 1: Beginner

Maps a request size to the index of the smallest power-of-two class that covers it, or a typed error for zero and oversized requests.

## Tier 2: Silicon Reality

O(1) on both rejection paths (zero, above 2048); otherwise at most eight doubling iterations for requests up to 2048. The table is a stateless unit type with const functions: no runtime initialization, no per-instance state, and the doubling scan is exactly the log2 the power-of-two geometry implies. Requests above the largest class return RequestTooLarge naming the large-object allocator route (ticket CEP-104) instead of clamping.

## Silent Failure Checklist

1. Fallbacks: none; oversized requests are refused, never clamped to the top class.
2. Truncation: the class index is u32 and bounded by CLASS_COUNT on the success path.
3. Wrapping: the doubling scan cannot overflow because requests above 2048 return before it runs.
4. Error codes: ZeroSizedRequest, RequestTooLarge; boundary matrix pinned by test_size_class_boundary_matrix and totality by Kani harness MEM-b12.
