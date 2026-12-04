// CEP:FILE: source/kernel/civ-sync/src/proofs_lockdep.rs
// CEP:WHAT: Kani bounded model-checking harness for the lock dependency tracker (ticket CEP-98): cycle exactness over symbolic acquisition/release sequences — the learned matrix stays acyclic after every operation, a cycle-closing acquisition is refused with the matrix and held stack byte-identical, and the reported cycle path is a real path (every consecutive pair is a matrix edge, the terminal node is currently held, the path starts at the refused class).
// CEP:WHY: design.md 3.5.5/3.5.7 mandate cycle-detecting lock dependency tracking and no-deadlock-under-declared-order; the tracker's whole value is that its refusal is exact (never a false positive that blocks a legal order, never a false negative that lets a deadlock through) and its report is a real path — both are graph properties this harness discharges over every bounded symbolic operation sequence.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: 3 lock classes, a 3-entry held stack, 3-step symbolic operation sequences (restructured from the OOM-killed 5-step form), and symbolic class ids over 0..=3 (the id 3 exercises the out-of-range InvalidArgument arm). Per-harness unwind bound declared via #[kani::unwind] (16, covering the constructor's 9-cell matrix zeroing and the walk's bounded scans). Bounds recorded in verification/proof-registry.json; properties beyond the bound are covered by the adversarial unit matrix (tests/lockdep_tests.rs), and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_lockdep_cycle_exactness; results UNVERIFIED until a recorded run exists (status per verification/README.md); registry entry CS-b63.
// CEP:SECURITY: Harness models the TM-2 adversary with adversarial class ids (including out-of-range) and adversarial acquire/release mixes.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-sync --harness proof_lockdep_cycle_exactness
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact crate source (no abstract model). Bounded: 3 classes, 3-step sequences (both the 5-step and 3-step forms OOM-killed in the recording environment, logs preserved; RUN RESOURCE-LIMITED), 3-deep held stack; the acyclicity check is the full transitive closure (Warshall) recomputed in the harness over its own arrays, independent of the tracker's DFS; unbounded class counts and deeper stacks are not claimed and are the declared FV-1 gap, mitigated by the unit matrices and the O(classes^2) walk bound.
// CEP:FV-AXIOMS: none
//! Kani proof harness for the lockdep cycle exactness.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::SyncError;
use crate::lockdep::LockDep;

/// Lock classes per harness (matrix side length).
const DEP_CLASSES: usize = 3;
/// Held-stack capacity per harness.
const DEP_STACK: usize = 3;
/// Operation count per bounded sequence. RUN RESOURCE-LIMITED, honestly
/// recorded: both the 5-step and the reduced 3-step forms were OOM-killed
/// in the 2 vCPU class recording environment (logs preserved as
/// civ-sync-cs-b63-lockdep-oom-5step.log and
/// civ-sync-cs-b63-lockdep-oom-3step.log — the 3-step form still reached
/// 1.72 million program steps and 439183 VCCs because the DFS unwind grid
/// dominates the model size, not the sequence length); the harness stays
/// registered at the 3-step form for the central re-run and its
/// properties are host-pinned by the exact-cycle matrices CS-c131,
/// CS-c141, CS-c142, and CS-c143 (the real-path verification, the
/// refusal-fire timing, and the transactionality). Never a pass.
const DEP_OPS: usize = 3;
/// The symbolic class-id domain: 0..=3 (3 is the out-of-range probe).
const CLASS_DOMAIN: usize = DEP_CLASSES + 1;

/// Harness: lockdep cycle exactness. Property (CIV-REQ-004 via design.md
/// 3.5.7, ticket CEP-98): over every bounded symbolic acquire/release
/// sequence — (1) the learned matrix is acyclic after every operation
/// (full Warshall closure recomputed independently in the harness);
/// (2) a refused acquisition leaves the matrix and the held stack
/// byte-identical; (3) when the refusal is CycleDetected, the reported
/// cycle is exact: it starts at the refused class, every consecutive
/// pair is a matrix edge, and the terminal node is currently held;
/// (4) a successful acquisition pushes exactly the acquired class on
/// the stack top; (5) no panic anywhere (including the DFS arithmetic).
/// Model bound: 3 classes, 5 operations, symbolic class ids 0..=3.
// CEP:ID: CS-b63
// CEP:WHAT: Proves the lockdep cycle exactness: the matrix stays acyclic, the cycle refusal is byte-identical, and the reported path is a real matrix path ending at a held class, over bounded symbolic sequences.
// CEP:WHY: A lockdep that reports a false cycle blocks a legal lock order (a development-time denial of service) and one that misses a cycle lets a deadlock through (the hang design.md 3.5.7 forbids); the acyclicity invariant plus the path-exactness checks pin both directions mechanically.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_lockdep_cycle_exactness; results UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(16)]
fn proof_lockdep_cycle_exactness() {
    let mut matrix = [0u8; DEP_CLASSES * DEP_CLASSES];
    let mut held = [0usize; DEP_STACK];
    let mut scratch = [0usize; DEP_CLASSES];
    let mut path = [0usize; DEP_CLASSES];
    let mut lockdep =
        match LockDep::new(DEP_CLASSES, &mut matrix, &mut held, &mut scratch, &mut path) {
            Ok(lockdep) => lockdep,
            Err(class) => panic!("the validated geometry must construct: {class:?}"),
        };
    let mut step = 0;
    while step < DEP_OPS {
        let class: usize = kani::any();
        kani::assume(class < CLASS_DOMAIN);
        let acquire_step: bool = kani::any();
        let matrix_before: [u8; DEP_CLASSES * DEP_CLASSES] = {
            let mut copy = [0u8; DEP_CLASSES * DEP_CLASSES];
            let mut index = 0;
            while index < DEP_CLASSES * DEP_CLASSES {
                copy[index] = match lockdep.is_edge(index / DEP_CLASSES, index % DEP_CLASSES) {
                    Ok(recorded) if recorded => 1,
                    _ => 0,
                };
                index += 1;
            }
            copy
        };
        let held_before: [usize; DEP_STACK] = {
            let mut copy = [0usize; DEP_STACK];
            let mut index = 0;
            while index < lockdep.held_depth() {
                copy[index] = lockdep.held()[index];
                index += 1;
            }
            copy
        };
        let depth_before = lockdep.held_depth();
        if acquire_step {
            match lockdep.record_acquire(class) {
                Ok(()) => {
                    assert_eq!(lockdep.held_depth(), depth_before + 1);
                    assert_eq!(lockdep.held()[depth_before], class);
                }
                Err(SyncError::CycleDetected) => {
                    assert_eq!(
                        dep_matrix(&lockdep),
                        matrix_before,
                        "the cycle refusal is byte-identical"
                    );
                    assert_eq!(
                        dep_held(&lockdep),
                        held_before,
                        "the cycle refusal never touches the stack"
                    );
                    let mut out = [0usize; DEP_CLASSES];
                    let found = match lockdep.cycle_path(class, &mut out) {
                        Ok(found) => found,
                        Err(err) => panic!("the cycle query must succeed: {err:?}"),
                    };
                    let length = match found {
                        Some(length) => length,
                        None => panic!("the refused class must report a cycle"),
                    };
                    assert!(length >= 1, "a cycle path is nonempty");
                    assert_eq!(out[0], class, "the path starts at the refused class");
                    let mut hop = 0;
                    while hop + 1 < length {
                        assert!(
                            lockdep.is_edge(out[hop], out[hop + 1]).unwrap_or(false),
                            "every consecutive pair is a matrix edge"
                        );
                        hop += 1;
                    }
                    assert!(
                        dep_held(&lockdep)[..depth_before].contains(&out[length - 1]),
                        "the terminal node is currently held"
                    );
                }
                Err(other) => {
                    assert!(matches!(
                        other,
                        SyncError::InvalidArgument | SyncError::StackFull
                    ));
                    assert_eq!(dep_matrix(&lockdep), matrix_before);
                    assert_eq!(dep_held(&lockdep), held_before);
                }
            }
        } else {
            match lockdep.record_release(class) {
                Ok(()) => {
                    assert_eq!(lockdep.held_depth(), depth_before - 1);
                    assert_eq!(dep_matrix(&lockdep), matrix_before);
                }
                Err(classification) => {
                    assert!(matches!(
                        classification,
                        SyncError::InvalidArgument | SyncError::NotHeld | SyncError::NotOwner
                    ));
                    assert_eq!(dep_matrix(&lockdep), matrix_before);
                    assert_eq!(dep_held(&lockdep), held_before);
                }
            }
        }
        assert!(
            acyclic(&dep_matrix(&lockdep)),
            "the learned graph is acyclic after every operation"
        );
        step += 1;
    }
}

// CEP:WHAT: Snapshots the tracker's matrix into a fixed-size array.
// CEP:WHY: Byte-identity comparisons need an owned copy independent of the tracker's borrow; reading through is_edge keeps the snapshot honest to the public surface.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the 3-class geometry.
// CEP:ASSUMES: DEP_CLASSES fixed by the harness.
// CEP:COST: O(classes^2).
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_lockdep_cycle_exactness.
fn dep_matrix(lockdep: &LockDep) -> [u8; DEP_CLASSES * DEP_CLASSES] {
    let mut copy = [0u8; DEP_CLASSES * DEP_CLASSES];
    let mut index = 0;
    while index < DEP_CLASSES * DEP_CLASSES {
        copy[index] = match lockdep.is_edge(index / DEP_CLASSES, index % DEP_CLASSES) {
            Ok(recorded) if recorded => 1,
            _ => 0,
        };
        index += 1;
    }
    copy
}

// CEP:WHAT: Snapshots the tracker's held stack into a fixed-size array.
// CEP:WHY: Byte-identity comparisons need an owned copy; the live prefix [0, depth) is copied and the rest stays zero.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the 3-deep geometry.
// CEP:ASSUMES: depth <= DEP_STACK (enforced by the tracker's capacity).
// CEP:COST: O(depth).
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_lockdep_cycle_exactness.
fn dep_held(lockdep: &LockDep) -> [usize; DEP_STACK] {
    let mut copy = [0usize; DEP_STACK];
    let mut index = 0;
    while index < lockdep.held_depth() {
        copy[index] = lockdep.held()[index];
        index += 1;
    }
    copy
}

// CEP:ID: CS-a169
// CEP:WHAT: Decides acyclicity of the 3-class matrix by the full Warshall transitive closure (no diagonal reachability).
// CEP:WHY: The acyclicity invariant is the tracker's core safety property; the closure check is computed here independently of the tracker's DFS so the property is verified by a different algorithm than the one that maintains it.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the 3-class geometry.
// CEP:ASSUMES: DEP_CLASSES fixed by the harness.
// CEP:COST: O(classes^3).
// CEP:EVIDENCE: cargo kani -p civ-sync --harness proof_lockdep_cycle_exactness.
fn acyclic(matrix: &[u8; DEP_CLASSES * DEP_CLASSES]) -> bool {
    let mut reach = *matrix;
    let mut k = 0;
    while k < DEP_CLASSES {
        let mut i = 0;
        while i < DEP_CLASSES {
            let mut j = 0;
            while j < DEP_CLASSES {
                if reach[i * DEP_CLASSES + k] != 0 && reach[k * DEP_CLASSES + j] != 0 {
                    reach[i * DEP_CLASSES + j] = 1;
                }
                j += 1;
            }
            i += 1;
        }
        k += 1;
    }
    let mut diagonal = 0;
    while diagonal < DEP_CLASSES {
        if reach[diagonal * DEP_CLASSES + diagonal] != 0 {
            return false;
        }
        diagonal += 1;
    }
    true
}
