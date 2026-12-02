// CEP:FILE: source/kernel/civ-ac/src/audit.rs
// CEP:WHAT: The audit ring: the decision-class enumeration (Allow, DenyRule, DenyDefault, TransitionAllowed, TransitionDenied), the audit record (class, subject label, object label, monotone sequence number), and the bounded FIFO ring over caller backing with overwrite-oldest appends, in-order drains, and the u32 sequence wrap contract.
// CEP:WHY: design.md 9.2 lists audit records as an access-control component (9.6 requires every security property to be reviewable); a bounded ring with FIFO drain order and monotone sequences gives every denial investigation an exact, ordered evidence trail without allocation or unbounded growth.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Construction rejects an empty backing with BackingTooSmall; drain on an empty ring returns AuditEmpty; append is total (overwrite-oldest when full) and never fails.
// CEP:ASSUMES: The backing slice is caller-owned memory of AuditRecord values with unconstrained prior contents (never read until written by append); the ring holds at most capacity records; sequence numbers start at FIRST_SEQUENCE and wrap after the full u32 orbit of appends, so order comparison across the wrap is the caller's documented residual; persistence and tamper-evidence are outside the model (the audit-log machinery is a later increment).
// CEP:COST: O(1) append and drain; O(1) construction validation; no allocation.
// CEP:EVIDENCE: FIFO, overwrite-oldest, capacity, and sequence assertions in tests/ac_tests.rs; proof_audit_fifo_bounded over symbolic bounded appends.
// CEP:SECURITY: The audit trail is the review surface for the TM-2 adversary: records carry labels and classes only (no key material, no policy contents — design.md CIV-REQ-009), and overwrite-oldest is the documented bounded-memory trade, not silent loss.

//! The bounded audit ring.

use crate::error::AcError;
use crate::evaluate::Decision;
use crate::label::Label;

/// The first sequence number an appended record carries.
///
/// Sequences start here and advance by one per append, wrapping at the
/// u32 boundary; the zero value is reserved for the default record used
/// to initialize unused backing, so a live record never carries it.
// CEP:WHAT: The audit sequence origin constant.
// CEP:WHY: One named constant keeps the sequence origin explicit and documents the zero reservation that separates initialized-but-unused backing from live records.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The value is the origin, not a tunable.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: sequence assertions in tests/ac_tests.rs and proof_audit_fifo_bounded.
pub const FIRST_SEQUENCE: u32 = 1;

/// The class of one audit record.
///
/// The five classes cover both decided surfaces: the evaluator's three
/// outcomes and the transition manager's two. `Default` is `Allow`, the
/// first variant, used only to initialize unused backing.
// CEP:WHAT: The audit decision-class enumeration.
// CEP:WHY: design.md 9.2 audit records need one closed class set that distinguishes rule denials from default denials and allowed transitions from denied ones, so reviews attribute every decision.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type, total over its variants.
// CEP:ASSUMES: The class set is closed; the mappings from Decision and from transition outcomes are total.
// CEP:COST: One discriminant; Copy; comparisons O(1).
// CEP:EVIDENCE: class-mapping assertions in tests/ac_tests.rs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum AuditClass {
    /// An exact rule allowed the access triple.
    #[default]
    Allow,
    /// An exact rule denied the access triple.
    DenyRule,
    /// No rule matched the access triple: the default deny applied.
    DenyDefault,
    /// The transition pair was an explicit edge: the transition was allowed.
    TransitionAllowed,
    /// The transition pair was unlisted: the transition was denied.
    TransitionDenied,
}

impl AuditClass {
    /// The audit class of one evaluator decision.
    // CEP:WHAT: Maps a Decision outcome to its audit class.
    // CEP:WHY: The ring's class set is the evaluator outcome set plus the transition outcomes; one total mapping keeps the audit vocabulary in lockstep with the decision vocabulary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all decisions.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one discriminant selection.
    // CEP:EVIDENCE: mapping assertions in tests/ac_tests.rs.
    pub const fn from_decision(decision: Decision) -> AuditClass {
        match decision {
            Decision::Allow => AuditClass::Allow,
            Decision::DenyRule => AuditClass::DenyRule,
            Decision::DenyDefault => AuditClass::DenyDefault,
        }
    }

    /// The audit class of one transition outcome.
    // CEP:WHAT: Maps a transition outcome bit to its audit class.
    // CEP:WHY: The transition manager reports a boolean outcome; the audit class distinguishes the allowed and denied transitions for review.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over both outcomes.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one discriminant selection.
    // CEP:EVIDENCE: mapping assertions in tests/ac_tests.rs.
    pub const fn from_transition(allowed: bool) -> AuditClass {
        if allowed {
            AuditClass::TransitionAllowed
        } else {
            AuditClass::TransitionDenied
        }
    }
}

/// One audit record: a class, the two labels involved, and a sequence.
///
/// For access records the labels are the evaluated (subject, object)
/// pair; for transition records they are the requested (from, to)
/// pair. The sequence number is the append order witness.
// CEP:WHAT: The audit record over class, labels, and sequence.
// CEP:WHY: design.md 9.2 audit records: the record must carry the decision classification and the label pair the decision was about, plus the ordering witness, so a drained stream reconstructs the decision history exactly.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type.
// CEP:ASSUMES: Labels passed the constructor gate; the sequence zero marks an unused record (the default value used to initialize backing).
// CEP:COST: Copy type of one discriminant, two labels, one u32.
// CEP:EVIDENCE: record-content assertions in tests/ac_tests.rs and proof_audit_fifo_bounded.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct AuditRecord {
    /// The decision class of the audited event.
    pub class: AuditClass,
    /// The subject label (the from-label for transitions).
    pub subject: Label,
    /// The object label (the to-label for transitions).
    pub object: Label,
    /// The append-order sequence number of the record.
    pub sequence: u32,
}

/// The bounded FIFO audit ring over caller backing.
///
/// Appends write the next sequence number and, when the ring is full,
/// overwrite the oldest record (the documented bounded-memory trade:
/// the newest evidence survives; the oldest is dropped, never silently
/// reordered). Drains return records in append order and fail closed
/// with `AcError::AuditEmpty` when the ring is exhausted.
// CEP:WHAT: The audit ring over a caller-provided mutable record slice.
// CEP:WHY: design.md 9.2 audit records as a host-testable model: the ring gives the exact FIFO and capacity contracts a denial investigation needs, over caller memory, with no allocation.
// CEP:STATUS: complete
// CEP:FAILURE: new rejects an empty backing; drain returns AuditEmpty when exhausted; append is total.
// CEP:ASSUMES: One ring per backing at a time, enforced by the mutable borrow; the backing's prior contents are never read before append writes them; sequences wrap after the full u32 orbit (order comparison across the wrap is the caller's residual).
// CEP:COST: O(1) append and drain; O(1) construction validation; no allocation.
// CEP:EVIDENCE: FIFO, overwrite-oldest, and bound assertions in tests/ac_tests.rs; proof_audit_fifo_bounded.
// CEP:SECURITY: The evidence trail of every TM-2 denial: bounded, ordered, and content-minimal (CIV-REQ-009).
pub struct AuditRing<'a> {
    backing: &'a mut [AuditRecord],
    head: usize,
    len: usize,
    next_sequence: u32,
}

impl<'a> AuditRing<'a> {
    /// Builds the ring over a caller-provided backing.
    ///
    /// The backing must hold at least one slot; a zero-length backing
    /// is rejected with `AcError::BackingTooSmall` (an audit ring that
    /// can hold no record would be indistinguishable from a drained
    /// one — the model fails loudly instead). The backing's prior
    /// contents are not read: the ring starts empty and append is the
    /// only writer.
    // CEP:WHAT: Constructs the audit ring with the empty-backing gate.
    // CEP:WHY: The capacity contract belongs at the constructor where the caller sizes the backing (standards Law 6); the no-init contract documents why no write pass is needed.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns AcError::BackingTooSmall for a zero-length backing; constructs nothing.
    // CEP:ASSUMES: The backing is caller-owned memory; prior contents are never read (drain only returns records append wrote).
    // CEP:COST: O(1): one length check.
    // CEP:EVIDENCE: test_structures_reject_empty_backing.
    // CEP:SECURITY: Total over any backing argument.
    pub fn new(backing: &'a mut [AuditRecord]) -> Result<AuditRing<'a>, AcError> {
        if backing.is_empty() {
            return Err(AcError::BackingTooSmall);
        }
        Ok(AuditRing {
            backing,
            head: 0,
            len: 0,
            next_sequence: FIRST_SEQUENCE,
        })
    }

    /// Appends one record, overwriting the oldest when full.
    ///
    /// The record carries the next sequence number (starting at
    /// FIRST_SEQUENCE, advancing by one per append, wrapping at the u32
    /// boundary). When the ring is full the write lands on the oldest
    /// record and the head advances past it: the bounded-memory trade
    /// is overwrite-oldest, never reorder and never drop the newest.
    /// The append is total: it never fails and never panics.
    // CEP:ID: CS-d327
    // CEP:WHAT: Appends one audit record with overwrite-oldest semantics and the monotone sequence stamp.
    // CEP:WHY: design.md 9.2 audit records: the ring must keep the newest evidence under bounded memory and keep the append order exact (FIFO drain) so the drained stream reconstructs history; the sequence stamp makes the order verifiable per record.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total (the capacity bound is enforced by overwriting the oldest record).
    // CEP:ASSUMES: The capacity is at least one (the constructor gate); the sequence wraps after the full u32 orbit (documented residual: order comparison across the wrap is modular).
    // CEP:COST: O(1): one remainder, one write, one increment.
    // CEP:EVIDENCE: overwrite-oldest and sequence assertions in test_audit_fifo_overwrite_oldest_and_bound; proof_audit_fifo_bounded over bounded symbolic appends.
    // CEP:SECURITY: The audit trail's bounded-memory contract: newest evidence survives, oldest is dropped by documented policy (CIV-REQ-009 content minimality).
    pub fn append(&mut self, class: AuditClass, subject: Label, object: Label) {
        let capacity = self.backing.len();
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1);
        let position = (self.head + self.len) % capacity;
        self.backing[position] = AuditRecord {
            class,
            subject,
            object,
            sequence,
        };
        if self.len == capacity {
            self.head = (self.head + 1) % capacity;
        } else {
            self.len += 1;
        }
    }

    /// Drains the oldest record, in append order.
    ///
    /// Returns the oldest live record and advances the head; an
    /// exhausted ring fails closed with `AcError::AuditEmpty`. The
    /// drain order is the append order: FIFO exactly.
    // CEP:WHAT: Pops the oldest audit record.
    // CEP:WHY: The denial investigation consumes the trail in order; the FIFO contract must be structural (head pointer), not a sort, so drains are O(1) and exact.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns AuditEmpty when the ring holds no record; otherwise returns the oldest and mutates only the head and length.
    // CEP:ASSUMES: The head always indexes the oldest live record (the append invariant).
    // CEP:COST: O(1): one remainder, one copy, one decrement.
    // CEP:EVIDENCE: FIFO assertions in test_audit_fifo_overwrite_oldest_and_bound; proof_audit_fifo_bounded.
    // CEP:SECURITY: The evidence-consumption path; exhaustion is a typed outcome, never a stale record.
    pub fn drain(&mut self) -> Result<AuditRecord, AcError> {
        if self.len == 0 {
            return Err(AcError::AuditEmpty);
        }
        let record = self.backing[self.head];
        self.head = (self.head + 1) % self.backing.len();
        self.len -= 1;
        Ok(record)
    }

    /// The number of live records.
    // CEP:WHAT: Returns the live record count.
    // CEP:WHY: The capacity bound (at most capacity live) needs a visible occupancy measure.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: bound assertions in tests/ac_tests.rs.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when the ring holds no record.
    // CEP:WHAT: Reports the drained condition.
    // CEP:WHY: The drain arm (AuditEmpty) is the closed exhaustion boundary; an explicit predicate documents the drained state.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: exhaustion assertions in test_audit_fifo_overwrite_oldest_and_bound.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The maximum number of records the backing can hold.
    // CEP:WHAT: Returns the record capacity.
    // CEP:WHY: The overwrite-oldest boundary needs a visible bound.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The backing length is fixed for the ring's lifetime.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: bound assertions in tests/ac_tests.rs.
    pub fn capacity(&self) -> usize {
        self.backing.len()
    }

    /// The sequence number the next append will stamp.
    // CEP:WHAT: Returns the next sequence counter.
    // CEP:WHY: Tests and the audit consumer observe the monotone state through one accessor; the value documents the wrap position.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The counter wraps at the u32 boundary by design.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: sequence assertions in tests/ac_tests.rs.
    pub fn next_sequence(&self) -> u32 {
        self.next_sequence
    }
}
