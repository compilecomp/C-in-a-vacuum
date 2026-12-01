// CEP:FILE: source/kernel/civ-klog/src/proofs/mod.rs
// CEP:WHAT: Kani harness module root for the kernel logging crate: module wiring for the five per-surface harness files (codec, ring, rate limiter, assertion decision, crash store), each carrying its own declared model bound and per-harness unwind annotation.
// CEP:WHY: design.md 3.1/17.2 logging and crash-recorder obligations (monotonic evidence order, bounded state, fail-closed untrusted decoding, no silent drops) must be discharged mechanically, not by review comments (standards 54.1 FV prime law); one harness file per surface keeps every file inside the FV-1 atomic-file bound (standards 62.5) without merging unrelated proof models into one body.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the proof run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded models, declared per harness file: ring capacity 3 with 4 nondeterministic operations, 9 rate-limit decisions on one key (the limit plus one, so the drop verdict is reachable) with non-decreasing ticks, 10 crash-store operations, assertion inputs over the full (bool, u16, u64) space, and codec inputs over the full symbolic byte space; per-harness unwind bounds are declared via #[kani::unwind] on every harness. Bounds are recorded in verification/proof-registry.json; properties beyond the bound are covered by checked and saturating arithmetic plus the adversarial test matrix, and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-klog --harness <name> per-harness runs; logs in verification/evidence/kani/; result status per verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the TM-2 adversary with kani::any over full u64/u16/u8 argument ranges where the threat model declares untrusted inputs (decoded frames, crash detail tokens, rate ticks).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-klog --harness <harness name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: ring operations <= 4 on a 3-slot ring, rate decisions <= 9 (RATE_LIMIT_PER_WINDOW = 8 in-window allows plus one, so the drop arm is reachable) with tick regression excluded by assumption (the regression arm is covered by test CS-c106), crash operations <= 10, codec frames symbolic over all 40 bytes; unbounded universality is not claimed and is the declared FV-1 gap, mitigated by runtime checked and saturating arithmetic.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the kernel logging crate.
//!
//! Every harness runs against the same source the kernel ships; there
//! is no separate abstract model to drift out of sync. Bounds are
//! declared per harness and registered in verification/proof-registry.json.

mod assertion;
mod codec;
mod crash;
mod rate;
mod ring;
