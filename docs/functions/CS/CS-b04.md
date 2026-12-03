# CapabilityTable::revoke_subtree

Function ID: CS-b04 (domain CS)

## Tier 1: Beginner

Revokes a capability and everything that was derived from it, directly or indirectly, and returns how many capabilities were revoked. The caller supplies a scratch array at least as large as the table. The cost is linear in the size of the revoked subtree.

## Tier 2: Silicon Reality

Two-pass cascade over the intrusive parent-to-child index recorded at derivation time (ticket CEP-16, closed at this increment). Pass 1 is a read-only depth-first walk of the child index that collects the packed handle of every live subtree member in prefix order into the caller-provided u64 worklist: it descends through `child_head` chains, ascends through recorded parent raws, resumes through sibling links, and stops when the walk returns to the cascade root, so each slot is visited at most twice and collected exactly once. Pass 2 revokes every collected member through the same single-target revoke path; prefix order means each member's parent is revoked first, so the guarded O(1) unlink inside revoke always takes the dead-parent path and no stale sibling link is ever followed. Cost is O(revoked) per cascade with zero allocation and the worklist contract unchanged from the pre-index design. The derivation forest is acyclic because a child's parent was live before the child existed, so parent-raw chains strictly decrease in slot birth order; the sibling links are chain-consistent exactly while the recorded parent is live (crate invariant 6), which is the only link form the walk follows. Validation of the root handle reuses revoke's classification (InvalidSlot, SlotEmpty, StaleHandle) and every check runs before any mutation.

## Silent Failure Checklist

1. Fallbacks: none; the cascade is explicit two-pass control flow over the intrusive index.
2. Truncation: the worklist must cover the slot capacity (WorklistTooSmall otherwise); the collect pass re-checks the bound before every write as fail-closed defense against a future invariant break, though an acyclic forest cannot exceed the capacity.
3. Wrapping: revoked count cannot exceed capacity; parent raws are exact 64-bit records; generation advance is the same wrapping u32 as single-target revoke with the same TM-3 residual, inherited by the parent-liveness guard used by both the walk and the unlink.
4. Error codes: InvalidSlot, SlotEmpty, or StaleHandle for the root exactly as revoke; WorklistTooSmall for an undersized worklist; a mid-cascade revoke failure is unreachable within the model and the retained propagation is defense.
