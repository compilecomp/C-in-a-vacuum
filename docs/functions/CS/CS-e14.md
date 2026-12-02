# civ-pci proof_msix_table_fits_bar

Function ID: CS-e14 (domain CS)

## Tier 1: Beginner

Machine-checked claim for the table-inside-window predicate: with a symbolic window base and a symbolic nonzero power-of-two size (both bounded), a fully symbolic table offset and entry count, the predicate equals the independent subtraction-based reference exactly, and an offset whose sum with the table length overflows the number domain always classifies as not fitting.

## Tier 2: Silicon Reality

Bounded model: base at most two to the thirty-second, size a nonzero power of two at most two to the twentieth, a fully symbolic u64 offset and u16 count (the length is the count times the entry size); unwind bound ten. The overflow arm is inside the model, not assumed away.

## Silent Failure Checklist

1. Fallbacks: none claimed; the iff is exact and the overflow arm fails closed.
2. Truncation: not applicable; the offset domain is the complete u64 space.
3. Wrapping: the overflow arm is the scenario's target: checked arithmetic classifies false instead of wrapping a table pointer into the window.
4. Error codes: the fit predicate feeds the outside-window rejection at the placement layer; here the claim is the exact boolean.
