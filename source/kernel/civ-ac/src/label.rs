// CEP:FILE: source/kernel/civ-ac/src/label.rs
// CEP:WHAT: The security-label lattice: named confidentiality and integrity ordinals over u8, the validated Label constructor that typed-rejects out-of-lattice ordinals, and the compound dominance relation (confidentiality at or above AND integrity at or above) that every policy rule, transition edge, and flow analysis is expressed against.
// CEP:WHY: design.md 9.2 lists security labels and mandatory access restrictions as access-control components (9.3 isolation builds on them); one bounded lattice with a single documented compound order gives the policy database, the transition manager, and the audit ring a shared comparison vocabulary instead of per-module ad-hoc comparisons, and the constructor gate is the TM-2 boundary that keeps forged ordinals out of every decision.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Label::new returns AcError::LabelOutOfRange for any ordinal above CONF_MAX or INTEG_MAX and constructs nothing; dominates and the accessors are total over every constructible label and never fail.
// CEP:ASSUMES: The lattice is the product of two chains: the confidentiality chain PUBLIC, RESTRICTED, CONFIDENTIAL, SECRET (ordinals up to CONF_MAX) and the integrity chain UNTRUSTED, TRUSTED (ordinals up to INTEG_MAX); both level counts are powers of two, so a raw byte folds into a lattice ordinal with one bitwise AND against the maximum ordinal; labels carry no compartments or categories (the richer label grammar belongs to the CEP-153 policy-administration increment).
// CEP:COST: O(1) per operation: at most two u8 comparisons plus one error construction for the gate, two comparisons for the order; a Copy type of two u8 fields, no allocation.
// CEP:EVIDENCE: lattice-boundary and dominance assertions in tests/ac_tests.rs; Kani harness proof_label_dominance_exact in src/proofs.rs (full symbolic u8 pairs through the gate, masked pairs through the order).
// CEP:SECURITY: Label claims arrive from untrusted callers (threat model TM-2: malicious caller presenting forged label ordinals from process credentials or inode metadata); the constructor is the only production path into the type, so no decision path ever compares a forged label.

//! Security labels over a bounded compound lattice.

use crate::error::AcError;

/// The public confidentiality ordinal: the secrecy lattice bottom.
pub const CONF_PUBLIC: u8 = 0;

/// The restricted confidentiality ordinal.
pub const CONF_RESTRICTED: u8 = 1;

/// The confidential confidentiality ordinal.
pub const CONF_CONFIDENTIAL: u8 = 2;

/// The secret confidentiality ordinal: the secrecy lattice top.
pub const CONF_SECRET: u8 = 3;

/// The highest legal confidentiality ordinal.
///
/// The confidentiality chain has a power-of-two level count, so
/// `raw & CONF_MAX` folds any raw byte into a legal ordinal; the Kani
/// harnesses use exactly this fold to drive the full u8 space through the
/// lattice.
// CEP:WHAT: The confidentiality lattice bound and the raw-byte fold mask.
// CEP:WHY: One named constant keeps the lattice top explicit at every comparison site instead of a scattered literal (standards Law 7) and documents the power-of-two fold that makes the full u8 space testable.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The value is the lattice top, not a tunable.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: boundary assertions in tests/ac_tests.rs; masking in src/proofs.rs.
pub const CONF_MAX: u8 = CONF_SECRET;

/// The untrusted (user) integrity ordinal: the integrity lattice bottom.
pub const INTEG_UNTRUSTED: u8 = 0;

/// The trusted (kernel) integrity ordinal: the integrity lattice top.
pub const INTEG_TRUSTED: u8 = 1;

/// The highest legal integrity ordinal.
///
/// The integrity chain has a power-of-two level count, so
/// `raw & INTEG_MAX` folds any raw byte into a legal ordinal.
// CEP:WHAT: The integrity lattice bound and the raw-byte fold mask.
// CEP:WHY: One named constant keeps the integrity top explicit at every comparison site and documents the power-of-two fold the Kani harnesses rely on.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The value is the lattice top, not a tunable.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: boundary assertions in tests/ac_tests.rs; masking in src/proofs.rs.
pub const INTEG_MAX: u8 = INTEG_TRUSTED;

/// A security label: one confidentiality and one integrity ordinal.
///
/// The label is a point in the product of the two ordinal chains. The
/// fields are private: the only production path to a `Label` is
/// `Label::new`, which typed-rejects out-of-lattice ordinals, so every
/// label that reaches a rule, a transition edge, a cache key, or an audit
/// record is inside the lattice by construction. `Default` is the lattice
/// bottom (public, untrusted), the fail-closed corner.
// CEP:WHAT: The security label structure over two private u8 ordinals.
// CEP:WHY: design.md 9.2 security labels need one shared value type; private fields plus a validating constructor make the lattice bound an invariant of the type instead of a convention every caller must remember (threat model TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: none; the structure has no failure paths, and every method is total.
// CEP:ASSUMES: Ordinals are the named constants of this module; Default is the lattice bottom and is used only for unused backing initialization, never as a decision value.
// CEP:COST: Two u8 fields; Copy; no drop glue; every method O(1).
// CEP:EVIDENCE: constructor-boundary and dominance assertions in tests/ac_tests.rs; proof_label_dominance_exact.
// CEP:SECURITY: Private fields; labels are opaque outside the crate's methods and accessors.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct Label {
    confidentiality: u8,
    integrity: u8,
}

impl Label {
    /// Builds a label from raw ordinals, validating the lattice bound.
    ///
    /// Both ordinals must be at or below their lattice maximum; anything
    /// else is a forged label claim and fails closed with
    /// `AcError::LabelOutOfRange`. The function is total over the full
    /// u8 pair space: every input yields `Ok` or the typed rejection,
    /// never a panic.
    // CEP:WHAT: Constructs a label from raw ordinals with the lattice-bound gate.
    // CEP:WHY: Label claims cross the trust boundary as raw ordinals (process credentials, inode metadata: the CEP-152 wiring), so the constructor is the single point that keeps forged ordinals out of every later decision (threat model TM-2; design.md 9.2 security labels).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns AcError::LabelOutOfRange for any ordinal above CONF_MAX or INTEG_MAX; constructs nothing on rejection.
    // CEP:ASSUMES: The caller passes raw ordinals from untrusted sources; the lattice bounds are the module constants.
    // CEP:COST: O(1): two comparisons plus at most one error construction.
    // CEP:EVIDENCE: rejection assertions in test_label_constructor_rejects_out_of_lattice; the full-u8 totality in proof_label_dominance_exact.
    // CEP:SECURITY: The TM-2 gate: untrusted ordinals are classified before any comparison sees them.
    pub const fn new(confidentiality: u8, integrity: u8) -> Result<Label, AcError> {
        if confidentiality > CONF_MAX || integrity > INTEG_MAX {
            return Err(AcError::LabelOutOfRange);
        }
        Ok(Label {
            confidentiality,
            integrity,
        })
    }

    /// The confidentiality ordinal of the label.
    // CEP:WHAT: Returns the confidentiality ordinal.
    // CEP:WHY: The audit record, cache key, and hash paths need the wire form of the ordinal; one accessor marks the boundary where the opaque label becomes a raw value again.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: accessor assertions in tests/ac_tests.rs.
    pub const fn confidentiality(self) -> u8 {
        self.confidentiality
    }

    /// The integrity ordinal of the label.
    // CEP:WHAT: Returns the integrity ordinal.
    // CEP:WHY: The audit record, cache key, and hash paths need the wire form of the ordinal; one accessor keeps the field private.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: accessor assertions in tests/ac_tests.rs.
    pub const fn integrity(self) -> u8 {
        self.integrity
    }

    /// True when this label dominates `other` under the compound order.
    ///
    /// The exact compound order: `a.dominates(b)` holds if and only if
    /// `a.confidentiality() >= b.confidentiality()` AND
    /// `a.integrity() >= b.integrity()`. The relation is the product of
    /// the two ordinal chains: reflexive, transitive, and antisymmetric
    /// (both directions hold only when the two labels are equal, because
    /// mutual `>=` on both ordinals forces equality on both ordinals).
    /// The evaluator never consults the order — rules are exact-match
    /// only — so the order is the vocabulary the policy author expresses
    /// mandatory restrictions against and the CEP-154 information-flow
    /// analysis consumes, never a hidden grant.
    // CEP:WHAT: Decides the compound dominance relation between two labels.
    // CEP:WHY: design.md 9.2 mandatory access restrictions need one documented order relation over the label lattice; centralizing it here keeps every consumer (policy authoring guidance, flow analysis) on the same relation instead of per-module re-derivations that can disagree at the boundary cases.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every constructible label pair, and pure comparisons never panic over any u8 pair.
    // CEP:ASSUMES: Both labels passed the constructor gate; the compound order is the documented product order, not a Bell-LaPadula read rule or a Biba write rule — the direction of each restriction is the policy author's statement in rules, not this predicate.
    // CEP:COST: O(1): two u8 comparisons; const-evaluable; no allocation.
    // CEP:EVIDENCE: compound-order and antisymmetry assertions in test_label_dominance_compound_order_and_antisymmetry; proof_label_dominance_exact over masked symbolic pairs.
    // CEP:SECURITY: Pure function of its arguments; no state, no disclosure (CIV-REQ-009).
    pub const fn dominates(self, other: Label) -> bool {
        self.confidentiality >= other.confidentiality && self.integrity >= other.integrity
    }
}
