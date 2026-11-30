# CapabilityTable::revoke_subtree

Function ID: CS-b04 (domain CS)

## Tier 1: Beginner

Revokes a capability and everything that was derived from it, directly or indirectly, and returns how many capabilities were revoked. The caller supplies a scratch array at least as large as the table.

## Tier 2: Silicon Reality

Breadth-first cascade over the parent links recorded at derivation time: the frontier is a caller-provided u64 worklist (no kernel allocation, standards 25.5), each frontier entry is revoked through the same single-target revoke path, and one O(capacity) discovery scan per revoked capability finds slots whose recorded parent raw matches the frontier entry. Each slot enters the frontier at most once because each capability records exactly one parent. Cost is O(revoked * capacity) with zero allocation; the slot array stores only child-to-parent edges, so any allocation-free discovery over this representation must scan the array once per frontier entry. A batched per-level scan or an intrusive child index would improve the constant and is tracked as ticket CEP-16. Validation of the root handle reuses revoke's classification (InvalidSlot, SlotEmpty, StaleHandle) and every check runs before any mutation.

## Silent Failure Checklist

1. Fallbacks: none; the cascade is explicit breadth-first control flow.
2. Truncation: the worklist must cover the slot capacity (WorklistTooSmall otherwise); each slot is enqueued at most once so the frontier cannot overflow a capacity-sized worklist.
3. Wrapping: revoked count cannot exceed capacity; parent raws are exact 64-bit records; generation advance is the same wrapping u32 as single-target revoke with the same TM-3 residual.
4. Error codes: InvalidSlot, SlotEmpty, or StaleHandle for the root exactly as revoke; WorklistTooSmall for an undersized worklist; a mid-cascade revoke failure is unreachable within the model and the retained propagation is defense.
