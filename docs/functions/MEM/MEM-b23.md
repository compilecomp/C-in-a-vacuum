# proof_map_unmap_iova_inverse

Function ID: MEM-b23 (domain MEM)

## Tier 1: Beginner

Kani harness proving the device map/unmap inverse over symbolic addresses, permissions, and in-window targets: the exact (pa, permissions) return, the exact translate answer, the accounting back to baseline, and exactly one queued DmaUnmapped event.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; declared bounds in the harness header and verification/proof-registry.json; UNVERIFIED until the central run. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every refusal is a typed error.
2. Truncation: none; the oracle comparisons are exact.
3. Wrapping: checked arithmetic wherever an extent is computed.
4. Error codes: the typed VmmError taxonomy (NotMapped for ungranted space, IotlbFull before mutation, and the argument classes).
