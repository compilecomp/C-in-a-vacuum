# civ-pci decode_bars

Function ID: CS-d84 (domain CS)

## Tier 1: Beginner

Decodes a whole list of window registers into the function's window set. Each register classifies itself; a 64-bit window consumes the next register as its upper half, and a 64-bit window at the last position is a typed rejection (its upper half would be an unrelated register). A list longer than the header's window area is a caller error. The set is built completely before it is returned, so a rejection leaves nothing behind, and the strict zero-answer policy (an unimplemented window is a rejection here, not a skip) is documented for the caller.

## Tier 2: Silicon Reality

O(slots): at most the type-0 slot count in iterations, each O(1) — classify, pair or not, decode, write into the fixed-size array, advance by one or two slots; memory is one fixed Option array plus a count; no allocation. The count advances only after a decode succeeds, so the set is transactional by construction.

## Silent Failure Checklist

1. Fallbacks: none; unimplemented windows are not silently skipped — a zero probe answer is the zero-size rejection by documented strictness, and the caller filters unimplemented windows before probing.
2. Truncation: a 64-bit window at the last slot is the truncated-pair rejection; an over-long list is the offset rejection.
3. Wrapping: the slot advance is additive under the validated list bound; no wrap is reachable.
4. Error codes: BadOffset (over-long list), Bar64Truncated, plus every propagated decode rejection.
