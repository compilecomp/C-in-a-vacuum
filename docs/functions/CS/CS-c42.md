# test_fresh_queue_empty_and_backing_validated

Function ID: CS-c42 (domain CS)

## Tier 1: Beginner

A test that construction rejects every wrong-sized backing store, that a fresh queue reports itself empty in every observable way, and that the error messages are the fixed strings the diagnostics contract promises.

## Tier 2: Silicon Reality

Three invalid backings (zero-length, undersized, oversized) are each rejected with InvalidArgument before any write; the fresh queue is probed on dequeue (None), steal_highest (None), can_steal (false), runnable_count (0), watermark (0), and level_len (Ok(0)); the six SchedError display strings are pinned exactly, longest 57 bytes. One leaked 1024-slot backing backs the empty-queue probes.

## Silent Failure Checklist

1. Fallbacks: none; every step is asserted, including the error strings.
2. Truncation: none; lengths are compared as usize.
3. Wrapping: none; no arithmetic beyond the length checks.
4. Error codes: InvalidArgument for all three invalid backings; any other classification fails the test.
