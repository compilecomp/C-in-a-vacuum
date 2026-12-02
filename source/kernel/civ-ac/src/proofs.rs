// CEP:FILE: source/kernel/civ-ac/src/proofs.rs
// CEP:WHAT: The Kani harnesses and shared symbolic-model scaffolding for the access-control engine: default-deny evaluation over symbolic triples and rule counts, and exact compound dominance with antisymmetry over the masked u8 space; the transition, cache, and audit-ring harnesses live in the sibling proofs_state module.
// CEP:WHY: design.md 9.2 (CIV-REQ-010) makes the default-deny and exact-order properties mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source with bounded symbolic models rather than sampled inputs; the split keeps every FV-1 file under the topology bound.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded models: policy and transition backings of two slots with symbolic counts up to the bound, a cache backing of two slots, an audit ring of capacity two with up to four symbolic appends, an invalidation sequence below three bumps, and symbolic label pairs masked into the lattice with one bitwise AND per ordinal (the level counts are powers of two).
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-ac --harness proof_<name> per entry; logs land in verification/evidence/kani/ at the central run; status per verification/proof-registry.json.
// CEP:SECURITY: The harnesses model the TM-2 adversary: forged label ordinals over the full u8 space, crafted cache keys, unlisted transition targets, and bounded replay sequences.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at the central run)
// CEP:FV-SCRIPT: cargo kani -p civ-ac --harness proof_evaluate_default_deny (and the sibling harnesses in proofs_state)
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harnesses exercise the exact shipped source over bounded symbolic domains (per-harness bounds in each block's CEP:ASSUMES); unbounded universality is NOT claimed — larger rule counts, cache capacities, ring capacities, and append counts are pinned by the adversarial unit matrix in tests/ac_tests.rs.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses and symbolic-model scaffolding.
//!
//! Every harness runs the real public API over bounded symbolic state;
//! the model bounds are the declared refinement, and the unit matrix
//! covers the bound edges.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::error::AcError;
use crate::evaluate::labels_valid;
use crate::label::{Label, CONF_MAX, INTEG_MAX};
use crate::policy::{Permission, PolicyDb, Rule};
use crate::Decision;

/// The rule capacity of the proof policy models.
pub(crate) const PROOF_RULES: usize = 2;

/// The edge capacity of the proof transition models.
pub(crate) const PROOF_EDGES: usize = 2;

/// The slot capacity of the proof cache models.
pub(crate) const PROOF_CACHE_SLOTS: usize = 2;

/// The capacity of the proof audit rings.
pub(crate) const PROOF_RING_CAPACITY: usize = 2;

/// The append bound of the proof audit models (above the ring capacity,
/// so overwrite-oldest is exercised).
pub(crate) const PROOF_APPEND_COUNT: usize = 4;

/// The exclusive upper bound of the proof invalidation sequences.
pub(crate) const INVALIDATION_BUMPS: u8 = 3;

/// The bit selecting the Write class in the permission mapping.
const PERMISSION_WRITE_BIT: u8 = 1;

/// The bit selecting the Execute class in the permission mapping.
const PERMISSION_EXECUTE_BIT: u8 = 2;

/// The bit selecting the transition classes in the audit mapping.
const AUDIT_TRANSITION_BIT: u8 = 1;

/// The bit selecting the denied outcomes in the audit mapping.
const AUDIT_OUTCOME_BIT: u8 = 2;

/// The bit selecting the default-deny class in the audit mapping.
const AUDIT_DEFAULT_BIT: u8 = 4;

/// Folds a raw byte pair into a lattice label with one AND per ordinal.
// CEP:WHAT: Builds a symbolic in-lattice label by masking.
// CEP:WHY: The level counts are powers of two, so masking reaches every lattice point from the raw byte space and keeps every harness label constructor-valid.
// CEP:STATUS: complete
// CEP:FAILURE: none; the masked ordinals are always in-lattice.
// CEP:ASSUMES: The power-of-two fold documented in the label module.
// CEP:COST: O(1); two ANDs and one validated construction.
// CEP:EVIDENCE: every harness in this module and in proofs_state.
pub(crate) fn symbolic_label(conf_raw: u8, integ_raw: u8) -> Label {
    Label::new(conf_raw & CONF_MAX, integ_raw & INTEG_MAX).unwrap()
}

/// Maps a raw byte onto the three permission classes.
// CEP:WHAT: Builds a symbolic permission class from bit selection.
// CEP:WHY: The class space is small and closed; bit selection reaches every variant from the raw byte space without modulo arithmetic.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every raw byte.
// CEP:ASSUMES: The bit constants are the proof-local mapping.
// CEP:COST: O(1); two bit tests.
// CEP:EVIDENCE: the evaluator and cache harnesses in this module and in proofs_state.
pub(crate) fn symbolic_permission(raw: u8) -> Permission {
    if raw & PERMISSION_WRITE_BIT == PERMISSION_WRITE_BIT {
        Permission::Write
    } else if raw & PERMISSION_EXECUTE_BIT == PERMISSION_EXECUTE_BIT {
        Permission::Execute
    } else {
        Permission::Read
    }
}

/// Maps a raw byte onto the five audit classes.
// CEP:WHAT: Builds a symbolic audit class from bit selection.
// CEP:WHY: The class space is small and closed; bit selection reaches every variant from the raw byte space.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every raw byte.
// CEP:ASSUMES: The bit constants are the proof-local mapping.
// CEP:COST: O(1); at most three bit tests.
// CEP:EVIDENCE: the audit-ring harness in proofs_state.
pub(crate) fn symbolic_class(raw: u8) -> crate::audit::AuditClass {
    if raw & AUDIT_TRANSITION_BIT == AUDIT_TRANSITION_BIT {
        if raw & AUDIT_OUTCOME_BIT == AUDIT_OUTCOME_BIT {
            crate::audit::AuditClass::TransitionDenied
        } else {
            crate::audit::AuditClass::TransitionAllowed
        }
    } else if raw & AUDIT_OUTCOME_BIT == AUDIT_OUTCOME_BIT {
        crate::audit::AuditClass::DenyRule
    } else if raw & AUDIT_DEFAULT_BIT == AUDIT_DEFAULT_BIT {
        crate::audit::AuditClass::DenyDefault
    } else {
        crate::audit::AuditClass::Allow
    }
}

/// Builds one fully symbolic policy rule.
// CEP:WHAT: Builds a symbolic rule over masked labels, a symbolic class, and a symbolic bit.
// CEP:WHY: The evaluator harness needs the whole rule space reachable inside the model bound.
// CEP:STATUS: complete
// CEP:FAILURE: none; every component is constructor-valid.
// CEP:ASSUMES: The symbolic components are unbounded raw bytes folded by the helpers.
// CEP:COST: O(1).
// CEP:EVIDENCE: proof_evaluate_default_deny.
pub(crate) fn symbolic_rule() -> Rule {
    let subject = symbolic_label(kani::any(), kani::any());
    let object = symbolic_label(kani::any(), kani::any());
    let permission = symbolic_permission(kani::any());
    let allow: bool = kani::any();
    Rule {
        subject,
        object,
        permission,
        allow,
    }
}

/// Harness: default-deny evaluation. Over a policy backing of two
/// slots loaded with a symbolic rule count from zero to the bound and
/// fully symbolic rules, and a fully symbolic query triple, the
/// decision equals the exact matching rule's bit when a rule matches
/// and the default deny otherwise — checked against an independent
/// linear reference the harness maintains itself — and no allow is
/// served without an exact allow rule. The evaluator never panics over
/// the modeled space (Kani checks panic freedom on every path).
// CEP:ID: CS-e41
// CEP:WHAT: Proves the evaluator's decision equals the exact rule when present and the default deny otherwise, over symbolic triples and bounded symbolic rule sets.
// CEP:WHY: design.md 9.2 default-deny rules (CIV-REQ-010): the miss semantics must be the default deny by structure, so an empty or partial policy never grants.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Bounded model: rule counts up to two over a two-slot backing (duplicates may be rejected by insert; the reference tracks the accepted set exactly), symbolic masked labels, symbolic classes, and the symbolic decision bit; unwind ten.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-ac --harness proof_evaluate_default_deny; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(10)]
fn proof_evaluate_default_deny() {
    let mut backing = [Rule::default(); PROOF_RULES];
    let mut policy = PolicyDb::new(&mut backing).unwrap();
    let mut reference: [Rule; PROOF_RULES] = [Rule::default(); PROOF_RULES];
    let mut reference_len: usize = 0;
    let rule_count: u8 = kani::any();
    kani::assume(rule_count <= PROOF_RULES as u8);
    for index in 0..PROOF_RULES {
        if (index as u8) < rule_count {
            let rule = symbolic_rule();
            if policy.insert(rule).is_ok() {
                reference[reference_len] = rule;
                reference_len += 1;
            }
        }
    }
    let subject = symbolic_label(kani::any(), kani::any());
    let object = symbolic_label(kani::any(), kani::any());
    let permission = symbolic_permission(kani::any());
    let decision = policy.evaluate(subject, object, permission);
    let mut expected = Decision::DenyDefault;
    for index in 0..reference_len {
        if reference[index].subject == subject
            && reference[index].object == object
            && reference[index].permission == permission
        {
            expected = if reference[index].allow {
                Decision::Allow
            } else {
                Decision::DenyRule
            };
        }
    }
    assert_eq!(
        decision, expected,
        "the decision disagrees with the exact-rule reference"
    );
    assert!(
        labels_valid(subject, object),
        "a typed label failed the gate"
    );
    assert!(
        matches!(policy.lookup(subject, object, permission), Some(true)) || !decision.is_allow(),
        "an allow was served without an exact allow rule"
    );
}

/// Harness: exact compound dominance. Over the full symbolic u8 pair
/// space the constructor typed-rejects out-of-lattice ordinals (Ok
/// exactly in-lattice, never a panic); over the masked pair the
/// dominance relation equals the exact compound comparison
/// (confidentiality at or above AND integrity at or above), mutual
/// dominance holds only on equal labels, and the order is reflexive.
// CEP:ID: CS-e42
// CEP:WHAT: Proves the compound order's exactness and antisymmetry over masked symbolic pairs and the constructor's typed rejection over the full u8 space.
// CEP:WHY: design.md 9.2 security labels and mandatory access restrictions (CIV-REQ-010): the vocabulary every rule and transition is written against must be exactly the documented compound order, and forged ordinals must be typed-rejected (TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Bounded model: full symbolic u8 pairs (unmasked) through the constructor gate and masked pairs (one AND per ordinal) through the order; unwind ten.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-ac --harness proof_label_dominance_exact; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(10)]
fn proof_label_dominance_exact() {
    let conf_a: u8 = kani::any();
    let integ_a: u8 = kani::any();
    let conf_b: u8 = kani::any();
    let integ_b: u8 = kani::any();
    let in_lattice_a = conf_a <= CONF_MAX && integ_a <= INTEG_MAX;
    assert_eq!(
        Label::new(conf_a, integ_a).is_ok(),
        in_lattice_a,
        "the constructor accepted or rejected off the documented boundary"
    );
    assert_eq!(
        Label::new(conf_b, integ_b).is_ok(),
        conf_b <= CONF_MAX && integ_b <= INTEG_MAX,
        "the constructor accepted or rejected off the documented boundary"
    );
    if !in_lattice_a {
        assert_eq!(
            Label::new(conf_a, integ_a),
            Err(AcError::LabelOutOfRange),
            "the forged label was not typed-rejected"
        );
    }
    let first = symbolic_label(conf_a, integ_a);
    let second = symbolic_label(conf_b, integ_b);
    let exact = (conf_a & CONF_MAX) >= (conf_b & CONF_MAX)
        && (integ_a & INTEG_MAX) >= (integ_b & INTEG_MAX);
    assert_eq!(
        first.dominates(second),
        exact,
        "dominance disagrees with the exact compound comparison"
    );
    if first.dominates(second) && second.dominates(first) {
        assert_eq!(first, second, "mutual dominance on distinct labels");
    }
    assert!(
        first.dominates(first),
        "the compound order is not reflexive"
    );
}
