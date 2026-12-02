// CEP:FILE: source/kernel/civ-ac/src/transition.rs
// CEP:WHAT: The domain-transition manager: the explicit (from-label, to-label) edge record, the TransitionTable over caller backing with bounded idempotent insertion, and the request decision that authorizes exactly the listed pairs and returns the label the caller must use afterwards.
// CEP:WHY: design.md 9.2 lists the domain transition manager as an access-control component (9.3 isolation depends on it); an explicit-hop-only table keeps escalation impossible without an administrative act — no ladder climbing, no reachability computation, no composed authorization — and the transitive closure stays the administrator's reviewed responsibility (CEP-154).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Construction rejects an empty backing with BackingTooSmall; insertion rejects a full backing with TransitionTableFull (a duplicate pair is an idempotent success, documented); request denies unlisted pairs with TransitionNotAllowed.
// CEP:ASSUMES: The backing slice is caller-owned memory of TransitionEdge values; the table models only the authorization of hops — re-labeling the subject after a granted transition is the caller's obligation, and the transitive closure over the table is administrative scope (CEP-154), never engine scope.
// CEP:COST: O(1) construction validation; insertion and request are O(len) scans; every operation constant memory beyond the backing.
// CEP:EVIDENCE: explicit-pair, escalation, chaining, and capacity assertions in tests/ac_tests.rs; proof_transition_no_escalation_without_rule over symbolic edges and requests.
// CEP:SECURITY: Transition requests are untrusted (threat model TM-2: a malicious caller requests arbitrary target labels to escalate); authorization is table membership only, and the failure direction is deny.

//! The domain-transition manager.

use crate::error::AcError;
use crate::label::Label;

/// One explicit transition edge: the from-label and the to-label.
///
/// The pair is the edge's entire identity: insertion of an already-listed
/// pair is an idempotent success (administrative replay is harmless), and
/// request authorizes exactly the listed pairs. `Default` is the
/// bottom-to-bottom pair, used only to initialize unused backing.
// CEP:WHAT: The transition edge record over one label pair.
// CEP:WHY: design.md 9.2 domain transition manager needs a value type that makes the pair (not any derived property like dominance) the unit of authorization.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type.
// CEP:ASSUMES: Labels passed the constructor gate.
// CEP:COST: Copy type of two labels.
// CEP:EVIDENCE: pair-identity assertions in tests/ac_tests.rs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct TransitionEdge {
    /// The label a subject transitions from.
    pub from: Label,
    /// The label a subject transitions to.
    pub to: Label,
}

/// The domain-transition table over caller backing.
///
/// The table holds at most `backing.len()` explicit edges. A request to
/// transition a subject from label `s` to label `t` is allowed exactly
/// when the pair `(s, t)` is in the table. There is no implicit rule:
/// identity transitions need their own edge, reverse hops need their own
/// edge, and a chain `s -> m -> t` never authorizes `s -> t` — each hop
/// is an explicit administrative act, and the transitive closure over
/// the table is the administrator's responsibility, reviewed by the
/// CEP-154 information-flow tooling (the engine never computes it).
// CEP:WHAT: The transition table over a caller-provided mutable edge slice.
// CEP:WHY: design.md 9.2 domain transition manager as a host-testable model: explicit-hop-only authorization makes no-escalation-without-rule a structural property of the table rather than a policy convention.
// CEP:STATUS: complete
// CEP:FAILURE: new rejects an empty backing; insert rejects capacity exhaustion (duplicates are idempotent); request denies unlisted pairs transactionally.
// CEP:ASSUMES: One table per backing at a time, enforced by the mutable borrow; the backing contents before construction are unconstrained and never read until written by insert.
// CEP:COST: O(len) insertion and request scans; no allocation.
// CEP:EVIDENCE: explicit-pair and chaining assertions in tests/ac_tests.rs.
// CEP:SECURITY: The no-ladder-climbing boundary: authorization is exactly the listed pairs (TM-2).
pub struct TransitionTable<'a> {
    backing: &'a mut [TransitionEdge],
    len: usize,
}

impl<'a> TransitionTable<'a> {
    /// Builds a transition table over a caller-provided backing.
    ///
    /// The backing must hold at least one slot; a zero-length backing is
    /// rejected with `AcError::BackingTooSmall` (a transition table that
    /// can hold no rule would silently deny everything, which is safe
    /// but indistinguishable from a construction mistake — the model
    /// fails loudly instead).
    // CEP:WHAT: Constructs the transition table with the empty-backing gate.
    // CEP:WHY: The capacity contract belongs at the constructor where the caller sizes the backing (standards Law 6).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns AcError::BackingTooSmall for a zero-length backing; constructs nothing.
    // CEP:ASSUMES: The backing is caller-owned memory; prior contents are never read.
    // CEP:COST: O(1): one length check.
    // CEP:EVIDENCE: test_structures_reject_empty_backing.
    // CEP:SECURITY: Total over any backing argument.
    pub fn new(backing: &'a mut [TransitionEdge]) -> Result<TransitionTable<'a>, AcError> {
        if backing.is_empty() {
            return Err(AcError::BackingTooSmall);
        }
        Ok(TransitionTable { backing, len: 0 })
    }

    /// Inserts one explicit edge after capacity validation.
    ///
    /// Inserting a pair that is already listed is an idempotent success:
    /// the table's authorization set is a set, and administrative replay
    /// of the same rule changes nothing. A full backing is rejected with
    /// `AcError::TransitionTableFull` and mutates nothing. Unlike the
    /// policy database there is no conflicting-decision hazard, because
    /// an edge carries no decision beyond its existence.
    // CEP:ID: CS-d322
    // CEP:WHAT: Appends one explicit transition edge with idempotent duplicate handling and a capacity gate.
    // CEP:WHY: design.md 9.2 domain transition manager requires the hop set to stay bounded and idempotent under administrative replay; a closed set keeps request's membership test exact.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TransitionTableFull when the backing is exhausted (the table is unchanged); duplicates return Ok without mutation.
    // CEP:ASSUMES: The edge's labels passed the constructor gate; the backing length is the capacity bound.
    // CEP:COST: O(len): one scan plus at most one write.
    // CEP:EVIDENCE: test_transition_table_capacity_and_idempotent_insert; bounded insertion in proof_transition_no_escalation_without_rule.
    // CEP:SECURITY: Administrative input is validated and bounded (TM-2); rejected edges leave no state.
    pub fn insert(&mut self, edge: TransitionEdge) -> Result<(), AcError> {
        for existing in &self.backing[..self.len] {
            if existing.from == edge.from && existing.to == edge.to {
                return Ok(());
            }
        }
        if self.len == self.backing.len() {
            return Err(AcError::TransitionTableFull);
        }
        self.backing[self.len] = edge;
        self.len += 1;
        Ok(())
    }

    /// Decides one transition request: allowed exactly for listed pairs.
    ///
    /// The request to move a subject from label `from` to label `target`
    /// returns `Ok(target)` exactly when the pair is an explicit edge,
    /// and `Err(AcError::TransitionNotAllowed)` otherwise. The returned
    /// label is the one the caller must use for every subsequent
    /// evaluation: re-labeling the subject is the caller's obligation
    /// (the engine holds no subject registry — that is the CEP-152
    /// labeling integration), and a caller that keeps evaluating under
    /// the old label gains nothing, because the old label's rules still
    /// govern the old label's accesses. Escalation attempts — a target
    /// above the subject in the lattice, the identity pair, a reverse
    /// hop, a composed route through intermediate labels — are all just
    /// unlisted pairs, and unlisted pairs deny.
    // CEP:ID: CS-d323
    // CEP:WHAT: Authorizes one transition request by exact pair membership.
    // CEP:WHY: design.md 9.2 domain transition manager and the no-escalation property: authorization must be exactly the listed pairs with no derived, composed, or transitive grants, so a confidentiality climb requires its own explicit rule for every hop (TM-2: the request's target label is untrusted input).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TransitionNotAllowed for every unlisted pair, mutating nothing; the Ok path returns the requested target unchanged.
    // CEP:ASSUMES: The live-edge prefix contains no duplicated pairs (insert invariant); the transitive closure is administrative scope (CEP-154), never computed here.
    // CEP:COST: O(len): one scan.
    // CEP:EVIDENCE: test_transition_requires_explicit_edge; proof_transition_no_escalation_without_rule over symbolic pairs and the composed-hop property.
    // CEP:SECURITY: The escalation boundary: no rule, no transition (CIV-REQ-010; TM-2).
    pub fn request(&self, from: Label, target: Label) -> Result<Label, AcError> {
        for edge in &self.backing[..self.len] {
            if edge.from == from && edge.to == target {
                return Ok(target);
            }
        }
        Err(AcError::TransitionNotAllowed)
    }

    /// The live edges in insertion order.
    // CEP:WHAT: Returns the live-edge prefix as a shared slice.
    // CEP:WHY: Inspection, tests, and the CEP-154 flow analysis need read access to the hop set without a copy.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1) slice construction.
    // CEP:EVIDENCE: used by the test matrix and the proof reference scans.
    pub fn edges(&self) -> &[TransitionEdge] {
        &self.backing[..self.len]
    }

    /// The number of live edges.
    // CEP:WHAT: Returns the live edge count.
    // CEP:WHY: Capacity accounting for the insert path and the tests.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: capacity assertions in tests/ac_tests.rs.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when no edge is live (the deny-everything table).
    // CEP:WHAT: Reports the empty-table condition.
    // CEP:WHY: The no-transition authorization property is most visible at the empty boundary; an explicit predicate documents it.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: empty-table behavior in test_transition_requires_explicit_edge.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The maximum number of edges the backing can hold.
    // CEP:WHAT: Returns the edge capacity.
    // CEP:WHY: The TransitionTableFull boundary needs a visible bound.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The backing length is fixed for the table's lifetime.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: capacity assertions in tests/ac_tests.rs.
    pub fn capacity(&self) -> usize {
        self.backing.len()
    }
}
