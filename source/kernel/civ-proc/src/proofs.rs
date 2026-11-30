// CEP:FILE: source/kernel/civ-proc/src/proofs.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the process manager: lifecycle state-machine totality over symbolic identifiers and transitions, and handle-salt isolation between processes.
// CEP:WHY: The lifecycle predicate and the salt isolation are the process boundary's mandatory properties (design.md 3.2, 9.1; threat model TM-3); both must be discharged mechanically over symbolic inputs (standards 54.1 FV prime law), not by review comments.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: table capacity is fixed per harness (4 slots), generation counters are u32, per-harness unwind bounds are declared via #[kani::unwind] (annotated on every harness), and identifier, state, and salt inputs are symbolic over their declared ranges. Bounds are recorded in verification/proof-registry.json; properties beyond the bound are covered by checked arithmetic plus tests, and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-proc; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json); registry entries in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the TM-3 adversary with kani::any over the full u64 identifier and salt ranges.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-proc
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: 4-slot tables, u32 generations, the five-state lifecycle; unbounded universality is not claimed and is the declared FV-1 gap, mitigated by runtime checked arithmetic.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the process manager.
//!
//! Every harness runs against the same source the kernel ships. Bounds are
//! declared per harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::ProcError;
use crate::state::ProcessState;
use crate::table::{Pid, ProcEntry, ProcessTable};
use civ_capability::Handle;

/// Slot capacity used by every harness.
const CAPACITY: usize = 4;

/// Harness: over a symbolic live process and a symbolic target state, the
/// transition table is total: it either performs exactly a legal transition
/// or refuses with a typed classification, and no input panics.
///
/// Property (crate invariant 1, threat model TM-2/TM-3 totality): for every
/// resolved process and target state, `transition` succeeds exactly when
/// `can_transition` allows it, and every other identifier classifies as
/// InvalidPid, PidEmpty, or StalePid.
///
/// Model bound: 4-slot table; one created process; symbolic target state and
/// symbolic identifier.
// CEP:ID: CS-c12
// CEP:WHAT: Kani harness proving lifecycle totality: transitions succeed exactly when the predicate allows, every other identifier fails closed with a typed classification, and no input panics.
// CEP:WHY: The transition predicate is the sole lifecycle authority (design.md 3.2); totality over symbolic identifiers and target states makes bypassing it or panicking on any input impossible within the model.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-proc; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json).
#[kani::proof]
#[kani::unwind(16)]
fn proof_process_state_machine_total() {
    let credentials: u64 = kani::any();
    let salt: u64 = kani::any();
    kani::assume(salt != 0);
    let mut backing = [ProcEntry::empty(); CAPACITY];
    let mut table = ProcessTable::new(&mut backing).unwrap();
    let live = table.create(credentials, salt).unwrap();

    let target_discriminant: u8 = kani::any();
    let target = match target_discriminant % 5 {
        0 => ProcessState::Ready,
        1 => ProcessState::Running,
        2 => ProcessState::Blocked,
        3 => ProcessState::Suspended,
        _ => ProcessState::Terminated,
    };
    let forged: Pid = Pid::from_raw(kani::any());
    let result = table.transition(forged, target);

    if forged == live {
        let (state, resolved_credentials) = table.lookup(live).unwrap();
        match result {
            Ok(()) => {
                assert_eq!(
                    state, target,
                    "successful transition must land on the target"
                );
                assert!(
                    ProcessState::Ready.can_transition(target),
                    "transition succeeded against the predicate"
                );
            }
            Err(ProcError::IllegalTransition) => {
                assert!(!ProcessState::Ready.can_transition(target));
                assert_eq!(state, ProcessState::Ready);
            }
            Err(other) => panic!("unexpected error class: {other:?}"),
        }
        assert_eq!(resolved_credentials, credentials);
    } else {
        assert!(
            matches!(
                result,
                Err(ProcError::InvalidPid) | Err(ProcError::PidEmpty) | Err(ProcError::StalePid)
            ),
            "every non-live identifier must fail closed with a typed error"
        );
    }
}

/// Harness: a handle exported under one live process's salt decodes under
/// another live process's salt to a different handle whenever the salts
/// differ, and export/import round-trips exactly when they match.
///
/// Property (crate invariant 4, threat model TM-3 cross-process guessing,
/// ticket CIV-3 scope): for all raw handles and all nonzero distinct salts
/// a != b: import_b(export_a(raw)) != raw; and import_a(export_a(raw)) ==
/// raw.
///
/// Model bound: 4-slot table; two created processes; symbolic raw handle and
/// symbolic nonzero salts.
// CEP:ID: CS-c13
// CEP:WHAT: Kani harness proving handle-salt isolation: cross-process import of an exported handle never reproduces the original handle under distinct salts, and same-process round-trips are exact.
// CEP:WHY: Capability transfer (design.md 9.1) must fail closed when a handle leaks across the process boundary (threat model TM-3, ticket CIV-3 scope); the XOR-mask isolation is information-theoretically as strong as the salt entropy, and this harness pins the encoding-level property over the full symbolic space.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); salts are symbolic nonzero u64 values standing in for kernel entropy.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-proc; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json).
#[kani::proof]
#[kani::unwind(16)]
fn proof_salt_isolates_handles() {
    let mut backing = [ProcEntry::empty(); CAPACITY];
    let mut table = ProcessTable::new(&mut backing).unwrap();
    let salt_a: u64 = kani::any();
    let salt_b: u64 = kani::any();
    kani::assume(salt_a != 0 && salt_b != 0);
    let process_a = table.create(1, salt_a).unwrap();
    let process_b = table.create(2, salt_b).unwrap();

    let raw: u64 = kani::any();
    let handle = Handle::from_raw(raw);
    let exported = table.export_handle(process_a, handle).unwrap();

    // Same-process round-trip is exact.
    let roundtrip = table.import_handle(process_a, exported).unwrap();
    assert_eq!(
        roundtrip.as_raw(),
        raw,
        "same-salt round-trip must be exact"
    );

    // Cross-process import never reproduces the original handle when the
    // salts differ: (raw ^ a) ^ b == raw implies a == b.
    let cross = table.import_handle(process_b, exported).unwrap();
    if salt_a != salt_b {
        assert_ne!(
            cross.as_raw(),
            raw,
            "a handle exported under one salt decoded to itself under another"
        );
    } else {
        assert_eq!(cross.as_raw(), raw);
    }
    let _ = process_b;
}
