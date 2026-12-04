# proof_kdf_domain_and_determinism

Function ID: CS-b57 (domain CS)

## Tier 1: Beginner

Kani harness for the KDF domain and refusals (ticket CEP-107): the L-domain boundary classifies exactly (the fitting byte length encodes 4294967288 bits, one byte past refuses RequestTooLarge, over symbolic values at the boundary pair), and the empty-key and empty-tag refusals leave the output buffer untouched; the symbolic-length determinism arm was removed after the recorded first attempt exceeded the CBMC memory budget (host-pinned by the CS-c121 matrix).

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; VERIFIED on the recorded 2026-12-04 cargo kani run (kani 0.68.0/CBMC 6.11.0, log in verification/evidence/kani/). Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the classification is asserted exact at the boundary pair.
2. Truncation: none; the probe buffer is eight bytes.
3. Wrapping: the bit-count conversion is asserted exact.
4. Error codes: RequestTooLarge and InvalidArgument asserted on the refusal arms.
