# test_statistics_accounting

Function ID: CS-c80 (domain CS)

## Tier 1: Beginner

A test that fresh counters are zero, delivered events count in the window and the total, suppressed events count as drops only, window advances reset the window and count windows, and the snapshot carries the identity fields.

## Tier 2: Silicon Reality

Pins the accounting across two lines (one delivering, one masked) and two window advances: events_total and window_events track the delivered stream exactly, masked_drops tracks the suppressed stream exactly, windows counts the advances, and the snapshot's vector, handler token, affinity, enabled, and deferred fields match the registration.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none; the counters under test stay far from saturation, which the Kani harness covers separately.
4. Error codes: none; accounting observations only.
