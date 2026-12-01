CEP-SMT VERIFICATION REPORT

Target: civ-intr VectorAllocator (harness proof_vector_alloc_unique)
Property: P-INTR-VECTOR-UNIQUE: no vector is handed out twice while live; no reserved vector (below RESERVED_LOW or the syscall vector) is handed out, claimed, or released; every refusal classifies exactly (VectorReserved, VectorInUse, VectorNotAllocated); the population equals the reservation plus the live set after every step (design.md 3.6 vector allocation)
Profile: CONTROL_FLOW + BOUNDS

Solver: Kani 0.68.0 bounded model checking (recorded run 2026-12-01)
Solver Version: kani-verifier 0.68.0 / CBMC 6.11.0 (recorded runs 2026-12-01, 2 vCPU/4 GiB; logs in verification/evidence/kani/)
Translation Engine: Kani GOTOC translation over the shipped crate source (no abstract model)

Maximum Steps: 50
Maximum Path Conditions: 50
Maximum Loop Iterations: 10
Solver Timeout: 30 seconds
Memory Limit: 512 MiB

Result: VERIFIED (recorded cargo kani run, 2026-12-01 environment: 2 vCPU, 4 GiB): UNSAT-class within the declared bounds; no counterexample within the model (392 checks, 0 failed)
SAT / UNSAT / UNKNOWN / TIMEOUT / BOUND_EXCEEDED / TRANSLATION_FAILURE

Explored Paths: all bounded modeled paths (per-harness log in verification/evidence/kani/)
Pruned Paths: assume-guarded arms outside the declared bounds (per the harness assumptions)
Unexplored Paths: sequences longer than three operations; covered by the checked arithmetic and the adversarial unit matrix (tests/intr_tests.rs) within the declared FV-1 bound

Counterexample: none (no violating path within the declared bounds)
Minimized Counterexample: n/a (no violating path within the completed bounds)

Assumptions: three symbolic operations (free, specific claim, lowest-free allocate) with symbolic u8 vectors over the full 256-vector space; a shadow multiset of at most three live claims tracks the allocator
Limitations: bounded model per the assumptions; evidence class E2: all modeled paths within the declared bounds satisfy the property (recorded run); the property holds within the declared bounds only

Reproduction Command: cargo kani -p civ-intr --harness proof_vector_alloc_unique
