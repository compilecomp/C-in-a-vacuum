# VaIndex::from_va

Function ID: MEM-a30 (domain MEM)

## Tier 1: Beginner

Decomposes any u64 virtual address into the four 9-bit table indices (PML4, PDPT, PD, PT) and the 12-bit page offset. Every index is in 0..=511 by construction because each field is masked, so an untrusted address cannot index outside a table.

## Tier 2: Silicon Reality

O(1): four shifts, four 9-bit masks, and one 12-bit offset mask; lower-bound optimal because extracting five fields requires at least five masks. The decomposition is defined for every u64 including non-canonical addresses (canonicality is the separate is_canonical predicate), and to_va is its exact inverse over the low 48 bits. One shared decomposition feeds map, unmap, protect, and query, so two operations can never disagree about which slot an address names.

## Silent Failure Checklist

1. Fallbacks: none; total function.
2. Truncation: bits 48..=63 of a non-canonical input are outside the fields by design; the caller classifies such inputs with is_canonical first.
3. Wrapping: shifts and masks only; every output field is bounded by its mask.
4. Error codes: none; callers validate canonicality and alignment.
