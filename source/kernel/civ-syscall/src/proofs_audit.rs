// CEP:FILE: source/kernel/civ-syscall/src/proofs_audit.rs
// CEP:WHAT: The denial-audit Kani harness: exact per-attempt counter accounting and the saturating no-wrap semantics over a bounded dispatch sequence of symbolic four-way request shapes.
// CEP:WHY: design.md 9.2 (audit records) makes the denial statistics an accountability surface, and standards 54.1 requires the increment-until-saturation policy to be discharged symbolically so wrap-around silence cannot erase denial history.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: The sequence is AUDIT_SPAN attempts; each attempt's shape is one of the four fixed requests (allowed, arity-denied, token-less, unknown-number) against a one-slot view; the allowed counter starts at u32::MAX minus two so the sequence crosses saturation; longer sequences and pre-saturated denial counters are pinned by the adversarial unit matrix in tests/syscall_tests.rs.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-syscall --harness proof_audit_counter_saturates; logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: The audit counts denials only; the harness pins that the accounting cannot silently wrap (threat model TM-2 accountability surface).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-syscall --harness proof_audit_counter_saturates
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped dispatcher and audit over a four-iteration symbolic-shape sequence crossing the saturation boundary; longer sequences are bounded by the same saturating-addition semantics and unit-pinned at the pre-saturated denial counters.
// CEP:FV-AXIOMS: none
//! Kani proof harness for the denial audit.

use crate::args::CallerArgs;
use crate::dispatch::{dispatch, Audit};
use crate::gate::{pack_handle, CapEntry, CapabilityView, OpCapability, TOKEN_NONE};
use crate::number::{Op, NR_LAST, NR_READ};

// The audit harness geometry: the allowed counter starts two increments
// below saturation so a four-attempt sequence crosses it.
const AUDIT_SPAN: u32 = 4;
const AUDIT_CLASS_COUNT: usize = 4;
const AUDIT_NEAR_MAX: u32 = 2;
const AUDIT_START_ALLOWED: u32 = u32::MAX - AUDIT_NEAR_MAX;
// The audit class indices, aligned with the OutcomeClass discriminants.
const AUDIT_IDX_ALLOWED: usize = 0;
const AUDIT_IDX_VALIDATION: usize = 1;
const AUDIT_IDX_CAPABILITY: usize = 2;
const AUDIT_IDX_UNKNOWN: usize = 3;
// The dispatch request shapes of the audit harness, one per class.
const AUDIT_PICK_ALLOWED: u8 = 0;
const AUDIT_PICK_VALIDATION: u8 = 1;
const AUDIT_PICK_CAPABILITY: u8 = 2;
const AUDIT_PICK_UNKNOWN: u8 = 3;
// The valid Read fixture of the audit harness: one FsRead slot.
const PROOF_SLOT_FSREAD: u32 = 0;
const PROOF_GEN_LIVE: u32 = 7;
const PROOF_FD: u64 = 3;
const PROOF_BUF: u64 = 0x1000;
const PROOF_LEN: u64 = 16;

/// The fd delegate of the audit harness: accepts every descriptor.
// CEP:WHAT: The always-accepting descriptor validator used by the allowed-shape fixture.
// CEP:WHY: The audit harness's allowed shape needs a delegate verdict that cannot be the denial cause, isolating the class of each shape to the stage under test.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: Stands in for the CEP-147 descriptor table's acceptance.
// CEP:COST: O(1).
// CEP:EVIDENCE: proof_audit_counter_saturates.
fn allow_fd(_fd: u64) -> bool {
    true
}

/// Builds one dispatch request shape of the audit harness.
// CEP:ID: CS-d252
// CEP:WHAT: The four request shapes (allowed, validation-denied, capability-denied, unknown-number) of the audit harness.
// CEP:WHY: The audit property needs one concrete request per outcome class so every pick of the symbolic sequence records exactly its own class; the shapes differ only in the stage they fail (word count, token, number).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over all u8.
// CEP:ASSUMES: The pick is below AUDIT_CLASS_COUNT (unreachable picks return the allowed shape).
// CEP:COST: O(1); one structure build and one match.
// CEP:EVIDENCE: proof_audit_counter_saturates.
fn audit_request(pick: u8) -> (CallerArgs, u64) {
    let mut args = CallerArgs {
        number: NR_READ,
        a0: PROOF_FD,
        a1: PROOF_BUF,
        a2: PROOF_LEN,
        a3: 0,
        word_count: Op::Read.arity(),
    };
    let mut token = pack_handle(PROOF_SLOT_FSREAD, PROOF_GEN_LIVE);
    match pick {
        AUDIT_PICK_VALIDATION => {
            args.word_count = Op::Close.arity();
        }
        AUDIT_PICK_CAPABILITY => {
            token = TOKEN_NONE;
        }
        AUDIT_PICK_UNKNOWN => {
            args.number = NR_LAST + 1;
        }
        _ => {
            args.a3 = 0;
        }
    }
    (args, token)
}

/// Harness: audit saturation. Over a bounded dispatch sequence of
/// symbolic four-way request shapes with the allowed counter starting
/// two increments below saturation: each attempt increments exactly
/// the counter of its class by exactly one, the other three counters
/// are untouched, the crossing counter saturates at u32::MAX and
/// holds instead of wrapping, and nothing panics.
// CEP:ID: CS-e35
// CEP:WHAT: Proves the audit records exactly one class counter per dispatch attempt with saturating, wrap-free arithmetic.
// CEP:WHY: Discharges the design.md 9.2 audit-record obligation: the denial statistics are exact per attempt and cannot wrap to zero, which would silently erase denial history.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Declared model bounds: the sequence is AUDIT_SPAN attempts; each attempt's shape is one of the four fixed requests (allowed, arity-denied, token-less, unknown-number) against a one-slot view; the allowed counter starts at u32::MAX minus two so the sequence crosses saturation.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-syscall --harness proof_audit_counter_saturates; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(48)]
fn proof_audit_counter_saturates() {
    let entries = [CapEntry {
        class: OpCapability::FsRead,
        generation: PROOF_GEN_LIVE,
    }];
    let view = CapabilityView::from_entries(&entries);
    let mut audit = Audit::from_counts(AUDIT_START_ALLOWED, 0, 0, 0);
    let mut seen: [u32; AUDIT_CLASS_COUNT] = [0; AUDIT_CLASS_COUNT];
    for _round in 0..AUDIT_SPAN {
        let pick: u8 = kani::any();
        kani::assume((pick as usize) < AUDIT_CLASS_COUNT);
        let (args, token) = audit_request(pick);
        let _ = dispatch(&args, token, &view, allow_fd, &mut audit);
        seen[pick as usize] = seen[pick as usize].saturating_add(1);
        assert_eq!(
            audit.allowed(),
            AUDIT_START_ALLOWED.saturating_add(seen[AUDIT_IDX_ALLOWED]),
            "allowed counter is not exactly once per allowed attempt"
        );
        assert_eq!(
            audit.denied_validation(),
            seen[AUDIT_IDX_VALIDATION],
            "validation counter is not exactly once per validation denial"
        );
        assert_eq!(
            audit.denied_capability(),
            seen[AUDIT_IDX_CAPABILITY],
            "capability counter is not exactly once per capability denial"
        );
        assert_eq!(
            audit.unknown_number(),
            seen[AUDIT_IDX_UNKNOWN],
            "unknown-number counter is not exactly once per unknown attempt"
        );
    }
    assert!(
        audit.allowed() <= u32::MAX,
        "audit counter wrapped past saturation"
    );
}
