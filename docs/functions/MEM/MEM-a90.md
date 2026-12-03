# DeviceSpace::map_dma_window

Function ID: MEM-a90 (domain MEM)

## Tier 1: Beginner

Grants one bounded DMA window: a canonical, page-aligned base, a length that is a nonzero whole number of pages whose extent does not overflow, and validated permissions. A window overlapping a device page or another window is an overlap refusal; the fixed-capacity registry refusing when full is a typed table-full error. A successful grant queues no event (grants add reachability, they do not invalidate).

## Tier 2: Silicon Reality

O(windows) overlap scan over the bounded registry plus O(1) argument validation; allocation-free. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every refusal is typed and mutates nothing.
2. Truncation: an extent that cannot be represented is refused, never truncated.
3. Wrapping: the base-plus-length check uses checked arithmetic.
4. Error codes: InvalidPermissions, NonCanonical, Unaligned, InvalidArgument, InvalidAddress, Overlap, DmaWindowTableFull.
