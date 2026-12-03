# DeviceSpace::new_with_levels

Function ID: MEM-a80 (domain MEM)

## Tier 1: Beginner

Adopts an arena as a device space of the requested paging mode, refusing every mode except the 4-level IOMMU mode with a typed InvalidArgument error. The refusal is fail-closed: nothing is adopted, the ring stays untouched, and no window is granted. The mode parameter is the CR4.LA57 stand-in surface, so a 5-level CPU space cannot silently become a device space.

## Tier 2: Silicon Reality

O(1); one mode comparison plus the total adoption of the 4-level branch. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the refused mode constructs nothing.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: InvalidArgument for any mode other than the 4-level IOMMU mode.
