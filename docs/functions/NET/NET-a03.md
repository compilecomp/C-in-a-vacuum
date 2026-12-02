# ArpFrame::emit

Function ID: NET-a03 (domain NET)

## Tier 1: Beginner

Writes a resolution frame back out in the same fixed shape: the layout constants, the operation, and the four addresses at their exact offsets. A buffer too small refuses with the typed truncation error and nothing is written; any frame that parsed re-emits its original bytes exactly.

## Tier 2: Silicon Reality

O(1): one capacity compare and ten fixed writes; the emit(parse) byte identity is proven by the ARP harness. Transactional on failure: the capacity gate precedes every write.

## Silent Failure Checklist

1. Fallbacks: none; an undersized buffer writes nothing.
2. Truncation: never truncates: the capacity check covers the whole fixed frame or refuses.
3. Wrapping: none; fixed-width encodes.
4. Error codes: SliceTooShort for a buffer below the fixed frame length.
