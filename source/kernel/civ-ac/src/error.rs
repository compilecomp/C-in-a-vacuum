// CEP:FILE: source/kernel/civ-ac/src/error.rs
// CEP:WHAT: The error taxonomy of the access-control engine: label-ordinal rejection, rule duplicate and capacity, transition denial and capacity, cache staleness and miss, audit emptiness, and the empty-backing construction rejection.
// CEP:WHY: Standards Law 6 requires explicit, bounded failure behavior, and design.md 9.2 makes every access decision a typed outcome; one total error enum makes every constructor gate, insert rejection, transition denial, and cache signal nameable at call sites and in proofs instead of a panic or a silent allow.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: The type itself represents failures; constructing a value has no failure path. Display never panics and never allocates.
// CEP:ASSUMES: The variant set is closed over this crate's public API; new failure modes require a new variant plus a registry update (design.md 0.3 completeness rule).
// CEP:COST: O(1) construction; Display writes one fixed message; no allocation.
// CEP:EVIDENCE: every variant asserted in source/kernel/civ-ac/tests/ac_tests.rs (error-arm matrix across the ten scenarios).
// CEP:SECURITY: Variants leak no policy contents, no labels, and no cache keys beyond the failure class itself (design.md CIV-REQ-009); messages are fixed strings, so denial surfaces carry no oracle for a probing caller (threat model TM-2).

//! Failure modes of the mandatory access-control engine.

use core::fmt;

/// Every failure the access-control engine can report.
///
/// No variant indicates a panic path; all are returned values. The set is
/// closed: new failure modes require a new variant plus a registry update
/// (design.md 0.3 completeness rule). Every variant is reachable through
/// the public API and asserted in the test matrix.
// CEP:WHAT: The closed error taxonomy of the access-control engine.
// CEP:WHY: One total error enum makes every label, policy, transition, cache, and audit failure nameable at call sites and in proofs, satisfying the bounded-failure law.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type represents failures and has no failure path of its own.
// CEP:ASSUMES: The variant set is total over the declared failure modes of the public API.
// CEP:COST: O(1) construction; Display is one fixed message; no allocation.
// CEP:EVIDENCE: error-arm assertions across tests/ac_tests.rs.
// CEP:SECURITY: Fixed messages only; no policy, label, or key disclosure (CIV-REQ-009).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum AcError {
    /// A label ordinal is above the lattice bound (`Label::new` gate).
    LabelOutOfRange,
    /// An inserted rule duplicates the exact subject, object, permission triple.
    RuleDuplicate,
    /// The policy backing store holds no free rule slot.
    PolicyFull,
    /// The requested (from, to) pair has no explicit edge in the transition table.
    TransitionNotAllowed,
    /// The transition table backing store holds no free edge slot.
    TransitionTableFull,
    /// A cache entry matched the key but its epoch is stale: recompute and fill.
    CacheStale,
    /// No cache entry matches the key: the slot is empty or holds a colliding key.
    CacheMiss,
    /// The audit ring holds no record to drain.
    AuditEmpty,
    /// A caller backing store is empty where at least one entry is required.
    BackingTooSmall,
}

impl fmt::Display for AcError {
    // CEP:WHAT: Renders each error variant as a fixed, allocation-free description.
    // CEP:WHY: Kernel diagnostics need human-readable access-control failures without heap formatting; fixed strings keep cost bounded, deterministic, and free of policy disclosure.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; Display::fmt is total over all variants and writes into the caller-provided formatter.
    // CEP:ASSUMES: The formatter backend honors the core::fmt contract.
    // CEP:COST: O(length of one fixed message); no allocation, no locks.
    // CEP:EVIDENCE: display assertions in test_error_display_covers_every_variant in tests/ac_tests.rs.
    // CEP:SECURITY: Fixed strings only; no label or policy contents in any message (CIV-REQ-009).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            AcError::LabelOutOfRange => "label ordinal outside the lattice",
            AcError::RuleDuplicate => "rule duplicates an exact policy triple",
            AcError::PolicyFull => "policy backing has no free rule slot",
            AcError::TransitionNotAllowed => "transition pair has no explicit rule",
            AcError::TransitionTableFull => "transition backing has no free edge slot",
            AcError::CacheStale => "cache entry is stale: recompute and fill",
            AcError::CacheMiss => "cache has no entry for the key",
            AcError::AuditEmpty => "audit ring holds no record",
            AcError::BackingTooSmall => "backing store needs at least one entry",
        };
        f.write_str(message)
    }
}

impl core::error::Error for AcError {}
