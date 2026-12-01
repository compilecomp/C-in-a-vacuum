# proof_size_class_table_total

Function ID: MEM-b12 (domain MEM)

## Tier 1: Beginner

A Kani harness proving the size-class table is total over the full usize request space and the full u32 class-index space with exact boundary classification.

## Tier 2: Silicon Reality

Full-space model check: every usize request either classifies ZeroSizedRequest (exactly zero), RequestTooLarge (exactly above 2048), or a class whose size covers the request and is minimal (size equals the minimum class or half the size is below the request); every u32 index either resolves to a power of two in 8..=2048 or classifies InvalidArgument. The doubling scan is bounded at eight iterations by the rejection ordering, so unwind 16 covers it with margin.

## Silent Failure Checklist

1. Fallbacks: none; no clamping path exists to hide.
2. Truncation: none; the inputs are the full native widths.
3. Wrapping: none reachable; the scan rejects above-max requests before doubling.
4. Error codes: ZeroSizedRequest, RequestTooLarge, InvalidArgument; any other classification panics the harness.
