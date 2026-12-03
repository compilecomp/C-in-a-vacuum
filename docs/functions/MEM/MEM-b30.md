# proof_revoked_window_fails_closed

Function ID: MEM-b30 (domain MEM)

## Tier 1: Beginner

Kani harness proving the revoked window fails closed: every symbolic interior address refuses translate with the typed NotMapped error, exactly like never-granted space.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; declared bounds in the harness header and verification/proof-registry.json; UNVERIFIED until the central run. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; every refusal is a typed error.
2. Truncation: none; the oracle comparisons are exact.
3. Wrapping: checked arithmetic wherever an extent is computed.
4. Error codes: the typed VmmError taxonomy (NotMapped for ungranted space, IotlbFull before mutation, and the argument classes).
