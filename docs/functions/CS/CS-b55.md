# proof_sha256_split_equivalence

Function ID: CS-b55 (domain CS)

## Tier 1: Beginner

Kani harness for the SHA-256 streaming-partition equivalence (ticket CEP-107): a fixed ten-byte message hashed one-shot equals the same message hashed in two parts at every symbolic split point 0..=10, so the buffering and block-boundary logic cannot drift from the one-shot path; the HMAC part-splitting arm was removed after the recorded first attempt exceeded the CBMC memory budget (the parts contract is host-pinned by the CS-c118 matrix).

## Tier 2: Silicon Reality

Kani bounded model over the shipped source; recorded attempt 2026-12-04: CBMC 6.11.0 ran out of memory in the 2 vCPU class recording environment during the solving phase — RUN RESOURCE-LIMITED, an honest non-claim, never a pass (log in verification/evidence/kani/); the CS-c117 partition sweep pins the same property on the host at every split point of a 200-byte message. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the digests are asserted equal.
2. Truncation: the model message is ten bytes; longer messages are unit-covered.
3. Wrapping: per the SHA-256 layer.
4. Error codes: none in the model domain.
