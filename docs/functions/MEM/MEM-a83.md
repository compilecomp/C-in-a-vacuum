# DeviceSpace::translate

Function ID: MEM-a83 (domain MEM)

## Tier 1: Beginner

Translates one device address through the second-level tables: the answer is the physical page and the granted permissions, or the typed NotMapped refusal when no mapping covers the address. This is the fail-closed boundary of the no-unauthorized-DMA-access obligation: an address outside every grant never translates. A DMA window covering the address answers with the window's identity translation and its permissions. The walk is read-only and never queues events.

## Tier 2: Silicon Reality

O(index_count) decodes, read-only; a window probe is O(windows) linear scans over the bounded registry. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; unmapped space is the typed NotMapped refusal.
2. Truncation: the decoded physical address is the codec's exact 12..=51 field.
3. Wrapping: none on the read path.
4. Error codes: NotMapped for ungranted space; InvalidEntry and ReservedFlags for structurally impossible entries.
