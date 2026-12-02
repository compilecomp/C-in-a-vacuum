# proof_capability_gate_enforced

Function ID: CS-e39 (domain CS)

## Tier 1: Beginner

A machine-checked argument that the gate grants exactly the right capability: a send or receive proceeds only when the presented token is the channel's exact bound endpoint of the right kind in the live registry; every other token is denied with the exact typed error and the offered message comes back untouched. Revoking the bound send endpoint after binding closes it.

## Tier 2: Silicon Reality

Kani bounded model check: the full symbolic u64 token space on both ends of a capacity-one channel, an independent classifier as the expected-outcome oracle, one symbolic mid-stream revocation, pending-count and repeated-resolution state witnesses; unwind eight; proof-time only.

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none at the gate.
4. Error codes: SendDenied, RecvDenied, and the resolution errors asserted exact, with the message returned intact on every send denial.
