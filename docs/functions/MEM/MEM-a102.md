# LargeObjectRegistry::free

Function ID: MEM-a102 (domain MEM)

## Tier 1: Beginner

The large-object release path (tickets CEP-104 and CEP-156): validates the handle (region bounds, occupancy, generation), marks the region free with a generation advance, and coalesces the freed run with an adjacent free neighbor on either side so no two free runs ever stay adjacent; an absorbed entry retires with its advanced generation preserved (never reset), so a recycled entry's epoch sequence stays monotone and a stale handle from any earlier epoch of the entry never revalidates; a forged or stale handle changes nothing.

## Tier 2: Silicon Reality

O(1) region work plus O(1) neighbor checks via the run-adjacency metadata; host test target. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; a stale or forged handle is refused before any state changes.
2. Truncation: none; the run record is the exact region.
3. Wrapping: the generation advances by one on every free (wrap is the u32 domain, the no-reuse argument).
4. Error codes: InvalidSlot, SlotNotLive, StaleHandle exactly as the slab taxonomy.
