# EntropyPool::new

Function ID: CS-a81 (domain CS)

## Tier 1: Beginner

Builds the entropy pool over a caller-provided u64 sample ring. Give it a mutable slice; it returns either a pool with zeroed accounting or a typed error.

## Tier 2: Silicon Reality

Construction is O(1) validation: the backing must be non-empty and at most POOL_MAX_SAMPLES (1024) slots, and ring position and accounting start at zero. No slot is written at construction, so a refused construction leaves the caller's store untouched.

## Silent Failure Checklist

1. Fallbacks: none; construction either succeeds or returns a typed error with no partial state.
2. Truncation: none; the POOL_MAX_SAMPLES ceiling keeps every sample count exactly representable.
3. Wrapping: none; counters start at zero and no arithmetic runs at construction.
4. Error codes: InvalidArgument for a zero-length backing and for a backing longer than POOL_MAX_SAMPLES.
