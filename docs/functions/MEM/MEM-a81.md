# DeviceSpace::map_iova

Function ID: MEM-a81 (domain MEM)

## Tier 1: Beginner

Maps one 4 KiB device page: the device address must be 48-bit canonical and page aligned, the physical target must be inside the encodable window and outside the page-table pool, and the permissions must be validated (write-only and empty grants are refused). An address a DMA window covers is an overlap refusal because the window is the coarser grant class. The leaf is minted through the shared entry codec and placed by the shared walk engine with full rollback on every failure path.

## Tier 2: Silicon Reality

O(index_count) walk with up to three fresh table allocations (PDPT, PD, PT) for a first page in a chain and O(512) scrubs on rollback; allocation-free once the chain exists. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every refusal is typed and mutates nothing.
2. Truncation: physical targets outside the encodable window are refused, never truncated.
3. Wrapping: checked alignment and window arithmetic.
4. Error codes: NonCanonical, Unaligned, InvalidAddress, PaInPool, InvalidPermissions, Overlap, DoubleMap, ArenaExhausted.
