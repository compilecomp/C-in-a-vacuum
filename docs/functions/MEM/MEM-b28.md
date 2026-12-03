# proof_unmap_iova_ring_full_transactional

Function ID: MEM-b28 (domain MEM)

## Tier 1: Beginner

Kani harness proving the device unmap's ring-full abort is transactional: byte-identical backing, unchanged accounting and registry, the mapping intact, and success with exactly one event after a drain.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; declared bounds in the harness header and verification/proof-registry.json; UNVERIFIED until the central run. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every refusal is a typed error.
2. Truncation: none; the oracle comparisons are exact.
3. Wrapping: checked arithmetic wherever an extent is computed.
4. Error codes: the typed VmmError taxonomy (NotMapped for ungranted space, IotlbFull before mutation, and the argument classes).
