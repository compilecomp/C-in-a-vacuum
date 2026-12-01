# entry::encode

Function ID: MEM-a26 (domain MEM)

## Tier 1: Beginner

Packs one 4 KiB-aligned physical address and one validated flag set into the single u64 page-table entry the hardware walker consumes. Give it an address and a MapFlags value; it returns the entry, or a typed error when the address is outside the encodable window or the flag combination is refused.

## Tier 2: Silicon Reality

O(1): one AND against the complement of ADDRESS_MASK (bits 12..=51), one flag validation, one OR to assemble the entry; no shift of the address is needed because the field and the alignment test share one mask. The mask test refuses 4 KiB-misaligned addresses and addresses above the 52-bit physical ceiling in one comparison, so the worst case is a single constant-time refusal. No table walk, no allocation, no locks; the result is constant-foldable on hot paths. The only refused flag combination is dirty set with accessed clear, a state the MMU cannot produce.

## Silent Failure Checklist

1. Fallbacks: none; every refusal is a typed VmmError and no entry is produced.
2. Truncation: out-of-window address bits are refused by the mask test, never silently masked off.
3. Wrapping: no arithmetic beyond one AND and one OR; both are total over u64.
4. Error codes: InvalidAddress for bits outside the 12..=51 window, InvalidFlags for dirty-without-accessed.
