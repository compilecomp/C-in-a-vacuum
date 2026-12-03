# test_coalesce_matrix

Function ID: MEM-c17 (domain MEM)

## Tier 1: Beginner

Unit and property test: the adversarial matrix of huge-page promotion. It covers the round trip from the split at both granularities (the fold returns the exact leaf, the folded table returns to the free list, one Coalesce event), the NotCoalescible family (an unoccupied first or middle slot, differing permissions, a non-contiguous physical run, a misaligned run base, and finer mappings under a 1 GiB promotion), the GranularityMismatch family of an already-coalesced leaf, the argument and absence refusals, and the ring-full abort with byte-identical state.

## Tier 2: Silicon Reality

The uniform-range setups map 512 pages through the public 4 KiB surface, so the scan under test reads real minted entries, and the skewed-run family pins the base-alignment refusal (a contiguous run over a 4 KiB-offset base). Snapshots are retaken after each setup mutation, so the byte-equality claims compare exactly the refusal's own effect. Happy-path content is the two round trips and the direct fold of 512 present pages, under the reality-curve budget.

## Silent Failure Checklist

1. Fallbacks: n/a; test artifact.
2. Truncation: the minted leaf's base must be class-aligned or the fold is refused, never truncated.
3. Wrapping: the non-contiguous family uses a deliberate two-frame skip, the drift extreme.
4. Error codes: Unaligned, NonCanonical, NotMapped, GranularityMismatch, InvalidEntry, NotCoalescible, and TlbFull are pinned by name.
