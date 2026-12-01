# Slab::alloc_with_init

Function ID: MEM-a45 (domain MEM)

## Tier 1: Beginner

Allocates a slot, runs a caller-supplied constructor hook on its bytes, and rolls the allocation back through the free path if the hook fails.

## Tier 2: Silicon Reality

O(1) plus the hook's own cost: one indirect call (the only hidden cost, documented here per standards Law 1). Rollback reuses the proven release path, so free head, occupancy, and counters are restored exactly; the slot's generation advances, guaranteeing no handle for the rolled-back epoch can ever validate; slot bytes keep the hook's partial writes, cleared at that slot's next allocation when zero-on-alloc is on. This is the design.md 4.3 object-constructor surface; typed kernel-object wiring is ticket CEP-105.

## Silent Failure Checklist

1. Fallbacks: none; hook failure propagates the hook's own error value verbatim after rollback.
2. Truncation: the hook receives exactly the slot's object_size bytes, bounded by the same slot arithmetic as every other access.
3. Wrapping: the generation advance on rollback wraps at 2^32 like the free path.
4. Error codes: Exhausted as for alloc; the hook's error value otherwise; rollback state equality pinned by test_zero_poison_and_hook_semantics.
