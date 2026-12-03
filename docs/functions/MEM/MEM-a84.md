# DeviceSpace::query_iova

Function ID: MEM-a84 (domain MEM)

## Tier 1: Beginner

Reads the translation covering a device address without erroring: a non-canonical address, an absent level, or ungranted space answers None, and a mapped page or covering window answers its physical target and permissions. Total over every u64, like the CPU-side query. A read-only probe that never queues events and never mutates.

## Tier 2: Silicon Reality

O(index_count) decodes plus the window probe, read-only. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the None answer is exact, not a default.
2. Truncation: none; the decoded record is exact.
3. Wrapping: none.
4. Error codes: none by design (the total probe classifies anomalies as None; translate is the erroring twin).
