# proof_window_grant_refusal_is_transactional

Function ID: MEM-b32 (domain MEM)

## Tier 1: Beginner

Kani harness proving the window-over-page conflict refusal is transactional: the typed Overlap error with the whole-word state comparison unchanged, the registry empty, and no event queued.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; declared bounds in the harness header and verification/proof-registry.json; UNVERIFIED until the central run. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every refusal is a typed error.
2. Truncation: none; the oracle comparisons are exact.
3. Wrapping: checked arithmetic wherever an extent is computed.
4. Error codes: the typed VmmError taxonomy (NotMapped for ungranted space, IotlbFull before mutation, and the argument classes).
