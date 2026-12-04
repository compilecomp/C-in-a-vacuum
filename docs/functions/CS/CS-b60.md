# proof_estimate_pool_wiring

Function ID: CS-b60 (domain CS)

## Tier 1: Beginner

Kani harness for the estimator-to-pool wiring (ticket CEP-108): for every symbolic window of at most 8 full-u64 samples into a 16-slot pool pre-filled with one symbolic sample, accumulate_measured either measures and commits exactly — the account advances by the window length and by window-length times the measured bits, the samples land in ring order behind the pre-filled slot, and the returned c_max equals an independent pairwise count recomputed in the harness — or refuses before touching the pool (empty, singleton) with the accounting and every backing byte identical.

## Tier 2: Silicon Reality

Kani bounded model over the shipped source (window <= 8 and backing 16 declared in the registry, with the estimator dependency stubbed to its documented contract via kani::stub after three OOM-killed un-stubbed forms — the stub returns a one-bit claim, so the nonzero-bits accounting flow IS in the model; the cap and PoolFull are host-pinned by the CS-c126 matrix at 100-sample windows); unwind 64; proof-time only. VERIFIED on the recorded 2026-12-04 cargo kani run (76 s, kani 0.68.0/CBMC 6.11.0 with -Z stubbing, log in verification/evidence/kani/; the estimator itself is discharged by CS-b58 and the host counting matrices). Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; commit and refusal are both asserted exact.
2. Truncation: none; the accounting delta is asserted as window-length times the measured claim.
3. Wrapping: the reference count and the accounting comparisons are exact integer arithmetic.
4. Error codes: InvalidArgument (empty window) and WindowTooSmall (singleton) asserted with byte-identical state; any other class panics the harness.
