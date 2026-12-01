// CEP:FILE: source/kernel/civ-heap/src/proofs_classes.rs
// CEP:WHAT: Kani bounded model-checking harness for the size-class table: totality over the full usize request space and the full u32 class-index space, with exact classification at every boundary and the covering-power-of-two property.
// CEP:WHY: design.md 4.3 requires the size-class front end to route requests exactly; the routing contract (zero and oversized requests fail closed, accepted requests map to the minimal covering class) must be discharged mechanically over the whole input space rather than at sampled boundaries.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the proof run. The harness is excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Full usize request and u32 class-index input spaces; the doubling scan is bounded at 8 iterations because requests above 2048 are rejected before the scan. Unwind bound 16 is declared via #[kani::unwind].
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: recorded central run 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): MEM-b12 VERIFIED; per-harness logs and central-run-results.tsv in verification/evidence/kani/; registry entry in verification/proof-registry.json.
// CEP:SECURITY: Request sizes are untrusted (security/threat_model.md TM-2); the harness covers the full space, so no clamping or silent-fallback path can hide.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-heap
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact kernel source functions over the full input space of both queries; the only model bound is the loop unwind (16), which covers the at-most-8-iteration doubling scan with margin. Unbounded universality beyond these signatures is not claimed.
// CEP:FV-AXIOMS: none
//! Size-class table harness for the kernel heap.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::classes::SizeClassTable;
use crate::error::HeapError;

/// Harness: the size-class table is total over the full usize request
/// space and the full u32 class-index space; classification is exact at
/// every boundary and the returned size is always the covering power of
/// two.
// CEP:ID: MEM-b12
// CEP:WHAT: Size-class table totality and exact classification over symbolic request and class-index spaces.
// CEP:WHY: Discharges the routing contract (design.md 4.3 size-class allocator): zero and oversized requests fail closed with typed errors, and every accepted request maps to a class whose size covers it minimally.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Full usize and u32 input spaces; the doubling scan is bounded by the rejection ordering (requests above 2048 return before the scan).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded central run 2026-12-01: VERIFIED, 0 of 38 failed (1 unreachable); log verification/evidence/kani/proof_size_class_table_total.log; registry MEM-b12.
#[kani::proof]
#[kani::unwind(16)]
fn proof_size_class_table_total() {
    let request: usize = kani::any();
    match SizeClassTable::class_index_for_size(request) {
        Err(HeapError::ZeroSizedRequest) => assert_eq!(request, 0),
        Err(HeapError::RequestTooLarge) => assert!(request > SizeClassTable::MAX_CLASS_SIZE),
        Ok(index) => {
            assert!(request > 0 && request <= SizeClassTable::MAX_CLASS_SIZE);
            assert!(index < SizeClassTable::CLASS_COUNT);
            let size = match SizeClassTable::object_size_for_class(index) {
                Ok(size) => size,
                Err(err) => panic!("in-range class index must resolve: {err:?}"),
            };
            assert!(size >= request, "class size must cover the request");
            assert!(
                size == SizeClassTable::MIN_CLASS_SIZE || size / 2 < request,
                "class size must be minimal for the request"
            );
        }
        Err(other) => panic!("unexpected classification: {other:?}"),
    }
    let index: u32 = kani::any();
    match SizeClassTable::object_size_for_class(index) {
        Ok(size) => {
            assert!(index < SizeClassTable::CLASS_COUNT);
            assert!(size >= SizeClassTable::MIN_CLASS_SIZE);
            assert!(size <= SizeClassTable::MAX_CLASS_SIZE);
            assert!(size.is_power_of_two());
        }
        Err(HeapError::InvalidArgument) => assert!(index >= SizeClassTable::CLASS_COUNT),
        Err(other) => panic!("unexpected classification: {other:?}"),
    }
}
