# proof_assertion_totality_and_token

Function ID: CS-b50 (domain CS)

## Tier 1: Beginner

A Kani harness proving the assertion decision is a total, deterministic function: the outcome's arm mirrors the condition for every symbolic (condition, message id, argument), fields are carried verbatim, and the crash detail token round-trips exactly (message id and masked argument preserved, reason restored).

## Tier 2: Silicon Reality

Bounded model check over the full symbolic (bool, u16, u64) input space: the harness asserts is_held equals the condition, the held arm carries the pair verbatim, the failed arm carries reason AssertionFailed with the id and argument verbatim, and detail_token/from_detail_token are inverses on the masked domain (restored argument equals the original AND the mask, restored id equals the original). Unwind 8 (no loops beyond the closed-set matches). VERIFIED (recorded run, kani 0.68.0 / CBMC 6.11.0): all checks UNSAT-class within the bound; log in verification/evidence/kani/proof_assertion_totality_and_token.log. The masking is the documented truncation convention: arguments above ARG_MASK lose their high bits in the token, stated in the source and pinned by test CS-c108, not silent.

## Silent Failure Checklist

1. Fallbacks: none; exactly one outcome per input is the proven property.
2. Truncation: the token packing's 48-bit argument mask is the documented convention; the proof pins the exact masked round trip.
3. Wrapping: none; no arithmetic beyond shifts and masks in the code under proof.
4. Error codes: none; the decision has no failure path (the abort it licenses is the port's scope, ticket CEP-119).
