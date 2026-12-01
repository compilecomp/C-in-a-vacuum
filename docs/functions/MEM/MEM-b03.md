# proof_map_unmap_inverse

Function ID: MEM-b03 (domain MEM)

## Tier 1: Beginner

Kani proof harness: mapping a symbolic page and unmapping it returns the exact (physical address, flags) pair, removes the mapping from query, returns the arena accounting to the pre-mapping baseline, and leaves exactly one queued invalidation event naming the address.

## Tier 2: Silicon Reality

Bounded model: a four-table arena (2048 backing words) covering the deepest 4 KiB walk (root plus three fresh tables); one symbolic page with canonical aligned virtual address, in-window above-pool physical address, and validated flags; unwind bound 2100 covers the 2048-word arena zeroing pass and the 512-entry release and occupancy loops. Registered in verification/proof-registry.json as MEM-b03; result RUN RESOURCE-LIMITED (recorded central run 2026-12-01: harness attempted, solver budget exceeded; property NOT established and NOT claimed; rerun on a larger runner to discharge). The inverse property is the observable contract of the mapper and unmapper pair over the full symbolic page space within the bound.

## Silent Failure Checklist

1. Fallbacks: n/a; proof artifact.
2. Truncation: the exact (pa, flags) return pins no lossy round-trip.
3. Wrapping: accounting sums are asserted against the fixed table total.
4. Error codes: n/a; the harness asserts the Ok paths plus the one-event accounting.
