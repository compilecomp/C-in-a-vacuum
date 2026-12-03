# AddressSpace::coalesce_pages_at_depth

Function ID: MEM-a76 (domain MEM)

## Tier 1: Beginner

The shared promotion engine behind coalesce_pages_2m and coalesce_pages_1g. It resolves the target slot, requires it to link a present child table, and scans all 512 child entries: every slot occupied, every entry decoding, every flag set equal to the first, every physical address exactly the first plus the slot times the stride, and the base aligned to the leaf class. The leaf is encoded before any mutation, one Coalesce event is queued, the pointer is replaced in one store, and the folded table is scrubbed on release.

## Tier 2: Silicon Reality

O(target_depth) read-only walk, one O(512) uniformity scan, O(1) enqueue, store, and scrubbed release. Encoding the leaf while still read-only means every refusal, including the flag gate and the ring-full abort, happens with zero mutations, so no partial coalesce can exist. The expected-address computation uses checked arithmetic, making a non-contiguous or overflowing run a typed refusal rather than a silent wrap. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; NotCoalescible never partially coalesces and never queues an event.
2. Truncation: the leaf's base alignment is checked before minting; the mint goes through the shared codec.
3. Wrapping: checked_mul and checked_add in the expected-address arithmetic.
4. Error codes: NotCoalescible for every content violation; GranularityMismatch when the slot already holds a leaf; InvalidEntry for a not-present intermediate or a misplaced PS bit; TlbFull before the mutation.
