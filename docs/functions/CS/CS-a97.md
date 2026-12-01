# IrqTable::lookup

Function ID: CS-a97 (domain CS)

## Tier 1: Beginner

Returns the read-only statistics snapshot of one live line: identity (vector, handler token, affinity), lifecycle and intent bits, nesting depth, the storm verdict, and the four saturating counters.

## Tier 2: Silicon Reality

Identifier forgery resistance: any u64 either resolves exactly to a live line's snapshot or fails closed with one of the three typed classes (pinned by Kani harness CS-b34 over the full u64 identifier space). The snapshot is a flat Copy built in one construction point, so the storm verdict it reports is computed at snapshot time and can never disagree with the line; no statistics consumer can mutate the line through it.

## Silent Failure Checklist

1. Fallbacks: none; a failed lookup returns a typed error, never a zeroed snapshot.
2. Truncation: none; the snapshot copies every field.
3. Wrapping: the counters are already saturated truths; the snapshot copies them unchanged.
4. Error codes: LineIdInvalid, LineIdEmpty, or StaleLineId; no other outcome exists for any u64 identifier.
