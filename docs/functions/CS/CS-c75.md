# test_storm_detection_window

Function ID: CS-c75 (domain CS)

## Tier 1: Beginner

A test that 1023 delivered events never trip the storm verdict, the 1024th event returns Stormed and trips it, and advancing the window clears the verdict, counts the window, and preserves the total.

## Tier 2: Silicon Reality

Pins the threshold boundary exactly (threshold minus one versus threshold) including that the threshold event is still delivered, and the window-reset semantics: window_events to zero, windows incremented, events_total preserved at 1024. The threshold event is also the verdict flip, so an off-by-one would fail one of the two sides.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: none; the outcomes under test are Ok(Delivered) and Ok(Stormed) classifications.
