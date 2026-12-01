# IrqTable::raise

Function ID: CS-a96 (domain CS)

## Tier 1: Beginner

Accounts one event on a line: a masked or disabled line suppresses delivery and counts a masked drop; a delivered event on a deferred line enqueues its work item first, so a full ring refuses the whole raise; delivery increments the window and total counters and returns the storm verdict.

## Tier 2: Silicon Reality

The ordering is the contract: enqueue happens before any accounting, so DeferredFull leaves the counters and the ring byte-identical (pinned by Kani harness CS-b36) while masked suppression is counted, never silent. The verdict is the pure threshold comparison over the window counter, and a Stormed outcome is still a delivered event: the model classifies, the mitigation policy belongs to the caller. Real handler dispatch is ticket CEP-111; the model accounts and classifies only.

## Silent Failure Checklist

1. Fallbacks: none; suppression is counted as a masked drop and exhaustion is a typed refusal, never a silent drop.
2. Truncation: none; the item is copied whole.
3. Wrapping: all event counters are saturating adds; the window reset is total.
4. Error codes: resolution errors, or DeferredFull when a deferred raise meets a full ring; no other failure exists on this path.
