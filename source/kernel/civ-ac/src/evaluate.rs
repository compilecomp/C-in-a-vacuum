// CEP:FILE: source/kernel/civ-ac/src/evaluate.rs
// CEP:WHAT: The default-deny policy evaluator: the Decision outcome enumeration, the labels_valid lattice gate, and the PolicyDb::evaluate decision function (the exact rule's bit when a rule matches, else the default-deny outcome).
// CEP:WHY: design.md 9.2 lists the policy evaluator and default-deny rules as access-control components; one total decision function with the default in the direction of deny makes the mandatory-restriction property provable: an unlabeled or unruled triple never grants access.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: evaluate is total: it never panics and never returns an error; the failure direction of every ambiguity (unvalidated labels, no matching rule) is Decision::DenyDefault.
// CEP:ASSUMES: Labels are typed values that passed the constructor gate; the labels_valid gate is the belt-and-braces predicate the raw-ordinal CEP-152 wiring must satisfy before constructing labels — over the typed API it is vacuously true, and the evaluator still checks it and fails closed, so the property does not depend on the constructor alone.
// CEP:COST: O(len) per decision: the gate's constant-time ordinal checks plus one exact-match scan; no allocation.
// CEP:EVIDENCE: exact-rule, default-deny, and gate assertions in tests/ac_tests.rs; proof_evaluate_default_deny over symbolic triples and rule counts.
// CEP:SECURITY: The decision function is the kernel's access choke point (design.md 9.2, 9.3); subjects and objects are untrusted (threat model TM-2), and the default is deny.

//! The default-deny policy evaluator.

use crate::label::{Label, CONF_MAX, INTEG_MAX};
use crate::policy::{Permission, PolicyDb};

/// The outcome of one access decision.
///
/// Three outcomes cover the evaluator: an exact rule allowed the triple,
/// an exact rule denied the triple, or no rule matched and the default
/// applied. The distinction between the two deny outcomes is the audit
/// trail's vocabulary (design.md 9.2 audit records): a rule-level denial
/// is a policy statement, a default denial is a coverage gap the
/// administrator must review.
// CEP:WHAT: The decision outcome enumeration.
// CEP:WHY: design.md 9.2 default-deny rules and audit records need the deny outcomes distinguished so denials are attributable; one closed enum keeps the outcome space total.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type, total over its variants.
// CEP:ASSUMES: The outcome set is closed; the audit class mapping is total.
// CEP:COST: One discriminant; Copy; comparisons O(1).
// CEP:EVIDENCE: outcome assertions across tests/ac_tests.rs.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// An exact rule allowed the triple.
    Allow,
    /// An exact rule denied the triple.
    DenyRule,
    /// No exact rule matched: the default-deny outcome.
    DenyDefault,
}

impl Decision {
    /// True only for the `Allow` outcome.
    ///
    /// Both deny outcomes are false: the predicate is the single
    /// decision-consumption point for gates, so no caller can mistake a
    /// denial class for a grant by comparing discriminants directly.
    // CEP:WHAT: Classifies a decision outcome as a grant.
    // CEP:WHY: Every access gate consumes the boolean grant, not the outcome class; one predicate keeps the grant definition in one place (fail closed: only Allow is a grant).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all outcomes.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one discriminant comparison.
    // CEP:EVIDENCE: grant assertions in test_cache_invalidation_fails_closed and proof_cache_invalidation_fail_closed.
    pub const fn is_allow(self) -> bool {
        matches!(self, Decision::Allow)
    }
}

/// True when both labels sit inside the lattice.
///
/// The gate checks every ordinal of both labels against the lattice
/// bounds. Over the typed API every label passed `Label::new`, so the
/// predicate is vacuously true; it exists as the documented validation
/// boundary the CEP-152 raw-ordinal wiring (process credentials and
/// inode metadata feeding labels) must satisfy, and the evaluator calls
/// it before any rule comparison so the decision path fails closed to
/// the default-deny outcome rather than trusting an unvalidated pair.
// CEP:WHAT: Validates both label ordinals against the lattice bounds.
// CEP:WHY: design.md 9.2 mandatory access restrictions and the TM-2 threat model require the decision path to carry its own ordinal gate rather than rely solely on the constructor, so the CEP-152 wiring cannot bypass validation by construction order.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate returning false for any out-of-lattice ordinal pair.
// CEP:ASSUMES: The lattice bounds are the label module constants.
// CEP:COST: O(1): four comparisons.
// CEP:EVIDENCE: gate assertions in tests/ac_tests.rs; the gate premise in proof_evaluate_default_deny.
// CEP:SECURITY: Defense in depth on the TM-2 boundary: the evaluator denies unvalidated label pairs.
pub fn labels_valid(subject: Label, object: Label) -> bool {
    subject.confidentiality() <= CONF_MAX
        && subject.integrity() <= INTEG_MAX
        && object.confidentiality() <= CONF_MAX
        && object.integrity() <= INTEG_MAX
}

impl PolicyDb<'_> {
    /// Decides one access triple: the exact rule, else the default deny.
    ///
    /// The decision is total: for any (subject, object, permission)
    /// triple the outcome is `Allow` exactly when a rule with the same
    /// triple and a true allow bit is present, `DenyRule` exactly when a
    /// rule with the same triple and a false bit is present, and
    /// `DenyDefault` when no rule matches — and also when either label
    /// fails the `labels_valid` gate (fail closed). No input panics, no
    /// input returns an error, and an empty database denies every
    /// triple (design.md 9.2 default-deny rules).
    // CEP:WHAT: Evaluates one access triple against the rule set with the default-deny contract.
    // CEP:WHY: design.md 9.2 policy evaluator and default-deny rules: the kernel's access choke point must be one total function whose miss semantics are the default deny, so the absence of a rule is a denial by construction, not by convention.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all inputs, with every ambiguity resolving to Decision::DenyDefault.
    // CEP:ASSUMES: The live-rule prefix holds no duplicate triples (insert invariant); labels passed the constructor gate and are re-checked by labels_valid.
    // CEP:COST: O(len): the constant-time gate plus one exact-match scan.
    // CEP:EVIDENCE: test_evaluate_exact_rule_and_default_deny; proof_evaluate_default_deny over symbolic triples, symbolic rules, and rule counts from zero to the model bound.
    // CEP:SECURITY: The TM-2 choke point: unvalidated labels deny, unmatched triples deny, and only an exact administrative rule grants (CIV-REQ-010).
    pub fn evaluate(&self, subject: Label, object: Label, permission: Permission) -> Decision {
        if !labels_valid(subject, object) {
            return Decision::DenyDefault;
        }
        match self.lookup(subject, object, permission) {
            Some(true) => Decision::Allow,
            Some(false) => Decision::DenyRule,
            None => Decision::DenyDefault,
        }
    }
}
