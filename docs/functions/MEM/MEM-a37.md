# AddressSpace::query

Function ID: MEM-a37 (domain MEM)

## Tier 1: Beginner

Reads the mapping covering a virtual address, if any, and returns its base physical address and flags. It is total and read-only: non-canonical addresses, absent levels, and structurally anomalous entries answer None; a 2 MiB leaf answers with its base and the large_page marker. Callers add the page offset themselves.

## Tier 2: Silicon Reality

O(4) walk levels, all read-only: no allocation, no mutation, no invalidation. The walk shares the mutating paths' validation, so a None answer means exactly that no covering mapping this model can name exists; anomalies that the mutating operations classify with typed errors are simply absent here, which keeps the probe total. Interior addresses of a 2 MiB leaf resolve to the leaf base in one PD-level lookup without descending into a PT.

## Silent Failure Checklist

1. Fallbacks: none; None is the only negative answer and it is the walked truth, not a default.
2. Truncation: the returned address is the decoded leaf field, exact by the codec.
3. Wrapping: masked indices only.
4. Error codes: none; the Option is the classification (mutating operations classify the same states with typed errors).
