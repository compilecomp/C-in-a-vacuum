# AddressSpace::unmap_leaf

Function ID: MEM-a66 (domain MEM)

## Tier 1: Beginner

The one engine behind unmap_4k, unmap_2m, and unmap_1g: it walks read-only to the target depth recording the parent chain, checks that the covering entry matches the requested granularity, queues exactly one invalidation event before any mutation (a full ring aborts with nothing written), clears the leaf, and releases now-empty intermediate tables upward along the recorded chain. It returns the unmapped physical address and flags.

## Tier 2: Silicon Reality

O(target_depth) read-only descends plus O(levels * 512) worst-case occupancy scans and scrubs on the release cascade; O(1) leaf clear; one ring enqueue. The root is never released. The pre-mutation enqueue is the fail-closed invalidation ordering: no unmap can complete without its queued event, and a full ring aborts before the write. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; refusals write nothing and the release path is infallible after validation.
2. Truncation: the returned mapping is the decoded entry, not a re-derived value.
3. Wrapping: slot indices are shift-masked; the chain record is bounded by the mode's depth.
4. Error codes: NotMapped when a level or the slot is absent; GranularityMismatch when the covering leaf is coarser or finer than the target; InvalidEntry for a PS bit at the deepest level or a structurally impossible intermediate; TlbFull aborts before mutation.
