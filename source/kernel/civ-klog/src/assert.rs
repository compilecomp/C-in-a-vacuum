// CEP:FILE: source/kernel/civ-klog/src/assert.rs
// CEP:WHAT: The kernel assertion decision model: the total check function (condition to Held or Failed), the fixed-format AssertionFailure evidence for the crash recorder, and the detail-token convention (message id in the high bits, masked argument in the low bits) with its documented truncation boundary.
// CEP:WHY: design.md 3.1 kernel assertions: an assertion is a decision, not a macro; standards Law 1 (no hidden cost) forbids macro wrappers that hide branch and call cost, so the check is a plain O(1) function and the abort itself is the port's scope (ticket CEP-119); the failure evidence feeds the crash recorder (design.md 17.2).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-119
// CEP:FAILURE: check never fails (total over every (bool, u16, u64) input: exactly one outcome per condition value); the detail token is a fixed packing with a documented truncation for arguments above ARG_MASK (the truncation is stated here and pinned by test, not silent); the module performs no abort (the real panic abort plus serial console sink is the port's scope, ticket CEP-119).
// CEP:ASSUMES: The crash recorder integration records the failure with the detail token before the port aborts (ordering is the port's contract); assertion message ids below MSG_CORE_LIMIT follow the same registry as log message ids; argument semantics are per assertion message id.
// CEP:COST: check is O(1) (one branch, one 8-byte copy); detail_token and from_detail_token are O(1) (two shifts and masks, no loops, no allocation); no macros, no formatting, no hidden cost.
// CEP:EVIDENCE: totality and token round-trip assertions in tests/klog_tests.rs; Kani harness CS-b50 proves the deterministic outcome and the exact token round-trip for every symbolic (condition, message_id, arg).
// CEP:SECURITY: The decision is a pure function of its arguments (no hidden state, no clock, no environment), so an attacker controlling inputs cannot change which outcome a condition maps to; the token truncation is bounded and documented.

//! Kernel assertion decisions (design.md 3.1 kernel assertions).

use crate::crash::PanicReason;

/// Width of the argument field inside the detail token, in bits.
pub const ARG_BITS: u32 = 48;

/// Shift placing the message id into the token's high bits.
pub const MESSAGE_SHIFT: u32 = ARG_BITS;

/// Width of the message id field inside the detail token, in bits
/// (message ids are u16).
pub const MESSAGE_BITS: u32 = 16;

/// Mask selecting the argument bits of the detail token.
pub const ARG_MASK: u64 = (1 << ARG_BITS) - 1;

/// Mask selecting the message id bits of the detail token.
pub const MESSAGE_MASK: u64 = ((1 << MESSAGE_BITS) - 1) << MESSAGE_SHIFT;

/// The fixed-format evidence one failed assertion produces for the
/// crash recorder.
///
/// Carries the panic reason (always [`PanicReason::AssertionFailed`]
/// when produced by [`check`]), the assertion message id, and the
/// assertion argument; the crash recorder consumes the packed detail
/// token (see [`AssertionFailure::detail_token`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct AssertionFailure {
    /// Panic reason recorded with the failure.
    pub reason: PanicReason,
    /// Registered assertion message id naming the assertion.
    pub message_id: u16,
    /// Assertion argument (arg0 semantics of the message id).
    pub arg: u64,
}

impl AssertionFailure {
    /// Packs the failure into the crash recorder's detail token:
    /// message id in bits 48..64, the argument's low 48 bits in bits
    /// 0..48.
    ///
    /// The convention is fixed-width, so no argument above
    /// `ARG_MASK` survives the token; that truncation is the documented
    /// boundary of the fixed-format design (a token that silently lost
    /// bits would be a silent failure; this one states the loss and the
    /// test matrix pins it).
    // CEP:WHAT: Packs (message_id, arg) into the u64 crash detail token (message id high, low 48 argument bits) with the truncation boundary documented and tested.
    // CEP:WHY: The crash recorder's record signature carries one u64 detail token (design.md 17.2); a fixed-width packing keeps the convention deterministic, allocation-free, and reversible for the dump reader instead of relying on any formatting.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every (message_id, arg). Arguments above ARG_MASK are truncated to their low 48 bits (documented convention, pinned by test_assertion_decision_totality_and_token; not a silent loss).
    // CEP:ASSUMES: MESSAGE_SHIFT + MESSAGE_BITS equals the u64 width (64), so the packing is lossless for message ids (u16 always fits) and lossy only for arguments above ARG_MASK.
    // CEP:COST: O(1): one mask, one shift, one or; no allocation.
    // CEP:EVIDENCE: round-trip assertions in test_assertion_decision_totality_and_token; harness CS-b50 (round-trip exactness for every symbolic message id and masked argument).
    // CEP:SECURITY: The packing is injective on (message_id, arg & ARG_MASK), so distinct failures below the mask cannot alias in the crash store.
    pub fn detail_token(&self) -> u64 {
        let masked_arg = self.arg & ARG_MASK;
        let shifted_id = (u64::from(self.message_id) << MESSAGE_SHIFT) & MESSAGE_MASK;
        shifted_id | masked_arg
    }

    /// Unpacks a detail token into failure evidence (the exact inverse
    /// of [`AssertionFailure::detail_token`]: `from_detail_token` of a
    /// token yields the same message id and the same masked argument).
    // CEP:WHAT: Unpacks a crash detail token back into AssertionFailure evidence (the exact inverse of detail_token on the masked domain).
    // CEP:WHY: The crash-dump reader (design.md 17.2) reads tokens from the store; the inverse must exist in code so reader and writer share one convention instead of two.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the full u64 token space (unknown token bits beyond the two fields are masked away by construction).
    // CEP:ASSUMES: The token layout is the detail_token convention (high bits message id, low 48 bits argument).
    // CEP:COST: O(1): two masks, one shift, one cast; no allocation.
    // CEP:EVIDENCE: round-trip assertions in test_assertion_decision_totality_and_token; harness CS-b50.
    pub fn from_detail_token(token: u64) -> Self {
        let message_id = ((token & MESSAGE_MASK) >> MESSAGE_SHIFT) as u16;
        let arg = token & ARG_MASK;
        AssertionFailure {
            reason: PanicReason::AssertionFailed,
            message_id,
            arg,
        }
    }
}

/// The decision of one assertion check.
///
/// `Held` carries the pair the caller may record at debug level (the
/// optional debug record); `Failed` carries the evidence the crash
/// recorder consumes before the port aborts (the abort is the port's
/// scope, ticket CEP-119).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum AssertionOutcome {
    /// The condition held; (message_id, arg) available for an optional
    /// debug-level log record.
    Held {
        /// Assertion message id.
        message_id: u16,
        /// Assertion argument.
        arg: u64,
    },
    /// The condition failed; record the evidence with the crash
    /// recorder, then abort (the abort is the port's scope, ticket
    /// CEP-119).
    Failed(AssertionFailure),
}

impl AssertionOutcome {
    /// True when the condition held.
    // CEP:WHAT: Reports whether the assertion held.
    // CEP:WHY: The two-arm decision is consumed by branch code; the predicate keeps call sites free of matching boilerplate.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: classification assertions in test_assertion_decision_totality_and_token; harness CS-b50.
    pub fn is_held(&self) -> bool {
        matches!(self, AssertionOutcome::Held { .. })
    }

    /// The held pair, when the condition held.
    // CEP:WHAT: Extracts the optional debug-record pair from a Held outcome.
    // CEP:WHY: The optional debug-level record of a passed assertion (design.md 3.1 kernel assertions) needs exactly this pair; None on Failed keeps the two arms disjoint.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: The caller decides whether debug recording is enabled (this crate holds no policy).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: pair assertions in test_assertion_decision_totality_and_token.
    pub fn held_pair(&self) -> Option<(u16, u64)> {
        match self {
            AssertionOutcome::Held { message_id, arg } => Some((*message_id, *arg)),
            AssertionOutcome::Failed(_) => None,
        }
    }

    /// The failure evidence, when the condition failed.
    // CEP:WHAT: Extracts the failure evidence from a Failed outcome.
    // CEP:WHY: The crash recorder integration consumes exactly this value; None on Held keeps the two arms disjoint.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: The port records the evidence before aborting (ordering contract of the crash path).
    // CEP:COST: O(1) (the evidence is Copy).
    // CEP:EVIDENCE: evidence assertions in test_assertion_decision_totality_and_token; harness CS-b50.
    pub fn failure(&self) -> Option<AssertionFailure> {
        match self {
            AssertionOutcome::Held { .. } => None,
            AssertionOutcome::Failed(failure) => Some(*failure),
        }
    }
}

/// The assertion check: one total, deterministic decision.
///
/// `true` maps to [`AssertionOutcome::Held`] with the pair available
/// for an optional debug-level record; `false` maps to
/// [`AssertionOutcome::Failed`] with evidence for the crash recorder.
/// No macro, no hidden cost: one branch and one 8-byte copy (standards
/// Law 1). The abort is deliberately not here (ticket CEP-119).
// CEP:ID: CS-a129
// CEP:WHAT: The total assertion decision function: condition true yields Held with the optional debug pair, false yields Failed with crash-recorder evidence.
// CEP:WHY: design.md 3.1 kernel assertions as a plain function (standards Law 1: no macro cost hiding), with the abort factored to the port (ticket CEP-119) so the decision is host-testable and Kani-checkable.
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-119
// CEP:FAILURE: none; total and deterministic over every (condition, message_id, arg) - exactly one outcome per condition value (harness CS-b50).
// CEP:ASSUMES: The port records the failure evidence and performs the real abort; assertion message ids follow the registry convention.
// CEP:COST: O(1): one branch, one 8-byte copy; no formatting, no allocation, no macros.
// CEP:EVIDENCE: test_assertion_decision_totality_and_token; harness CS-b50.
// CEP:SECURITY: Pure function of the arguments; no state, no clock, no environment.
pub fn check(condition: bool, message_id: u16, arg: u64) -> AssertionOutcome {
    if condition {
        return AssertionOutcome::Held { message_id, arg };
    }
    AssertionOutcome::Failed(AssertionFailure {
        reason: PanicReason::AssertionFailed,
        message_id,
        arg,
    })
}
