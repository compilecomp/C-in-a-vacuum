# IrqTable::unregister

Function ID: CS-a95 (domain CS)

## Tier 1: Beginner

Removes one line: resolves its identifier, releases the line's vector back to the allocator, scrubs the slot, pushes it onto the free list, and advances the slot's generation so the old identifier never resolves again.

## Tier 2: Silicon Reality

Destroy-closes-access, mirroring the civ-proc destroy contract: after a successful unregister the retired identifier classifies as StaleLineId on every operation because the slot's generation advanced past it, including identifiers still carried by queued deferred items, which fail closed at the consumer's resolution. The vector release precedes the slot rewrite, so a release failure propagates with the slot untouched. Residual: 2^32 unregisters of one slot wrap the generation to zero and can alias a pre-wrap generation-zero identifier; recorded, not assumed away.

## Silent Failure Checklist

1. Fallbacks: none; a refused unregister leaves the slot and the vector space unchanged.
2. Truncation: none; resolution bounds-checks the slot index first.
3. Wrapping: the generation bump is a wrapping add by design, with the 2^32 aliasing residual declared in the crate docs.
4. Error codes: LineIdInvalid, LineIdEmpty, or StaleLineId exactly as resolution classifies; the vector release error propagates.
