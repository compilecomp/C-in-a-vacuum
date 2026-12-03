# DeviceSpace::new

Function ID: MEM-a79 (domain MEM)

## Tier 1: Beginner

Adopts a page-table arena as a 4-level device address space: the arena's table 0 becomes the device root, the device invalidation ring starts empty, and no DMA window is granted. The construction is total because the arena has already validated its backing, so it cannot fail partially. The 4-level mode is the model's only IOMMU mode; a Five-mode parameter is a typed refusal at the sibling constructor.

## Tier 2: Silicon Reality

O(1) adoption of the arena reference; the arena constructor did the O(backing words) validation. No allocation, no I/O. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; construction is total over validated arenas.
2. Truncation: none; the arena validation already rejected short backings.
3. Wrapping: none; no arithmetic.
4. Error codes: none on this constructor; the mode-gated sibling returns InvalidArgument for a non-4-level mode.
