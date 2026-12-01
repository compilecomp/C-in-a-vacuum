// CEP:FILE: source/kernel/civ-thread/src/context.rs
// CEP:WHAT: The register-context model: a context-validity token (a nonzero monotonic value, zero when no valid context exists) plus the thread table's token access surface and capture primitive (design.md 3.3 register context).
// CEP:WHY: design.md 3.3 names the register context as a thread-manager component; storing a validity token instead of real register state keeps this crate a host-testable model while making "does this thread hold a saved register context" an exact, provable property, with the real register state deferred to the kernel execution-context increment (ticket CEP-92).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-92
// CEP:FAILURE: capture_context returns AccountingOverflow when the table's token counter exhausts u64 (unreachable within any table lifetime; declared and typed, not wrapped); the token type itself has no failure paths.
// CEP:ASSUMES: MODEL ONLY: the token is a monotonic validity stamp, not register state; a nonzero token means a saved register context exists, zero means none; distinct captures yield distinct tokens; real register save/restore arrives with the kernel execution-context infrastructure (design.md 3.1) per ticket CEP-92.
// CEP:COST: O(1) token issue (one checked add) and O(1) reads; no allocation.
// CEP:EVIDENCE: unit test test_migration_tls_and_context in source/kernel/civ-thread/tests/thread_resource_tests.rs.
// CEP:SECURITY: The token leaks no register contents because none exist in this model; it is kernel-internal state, never accepted from callers.

//! Register-context validity token model.

use crate::error::ThreadError;
use crate::id::ThreadId;
use crate::table::ThreadTable;

/// The register-context validity token: zero means no valid saved context.
// CEP:WHAT: The context-validity token type wrapping one u64.
// CEP:WHY: A newtype keeps "context valid" a type-level fact (zero is INVALID, every issued token is nonzero and distinct) instead of a scattered raw-u64 convention (standards 66.1 silence is a defect).
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-92
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: MODEL ONLY per the file header: the token stands in for real saved register state until ticket CEP-92 lands.
// CEP:COST: O(1) per operation; Copy type with no drop glue.
// CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs.
// CEP:SECURITY: Kernel-internal state; tokens are issued by the table, never accepted from callers.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContextToken(u64);

impl ContextToken {
    /// The token representing "no valid saved register context".
    // CEP:WHAT: The named invalid (zero) token value.
    // CEP:WHY: One named value keeps the zero-means-invalid convention explicit and single-sourced instead of a magic literal at every invalidation site.
    // CEP:STATUS: partial
    // CEP:OWNER: civ-maintainer
    // CEP:TICKET: CEP-92
    // CEP:FAILURE: none; constant definition.
    // CEP:ASSUMES: Zero is never issued by the table's capture primitive (the counter starts at zero and is incremented before use).
    // CEP:COST: compile-time only.
    // CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs.
    pub const INVALID: ContextToken = ContextToken(0);

    /// Builds a token from a raw counter value; callers inside the crate
    /// issue only nonzero values.
    // CEP:WHAT: Constructs a token from a raw u64.
    // CEP:WHY: The table's capture primitive needs the constructor; keeping it total and crate-disciplined (issue-side only) avoids a second validation path.
    // CEP:STATUS: partial
    // CEP:OWNER: civ-maintainer
    // CEP:TICKET: CEP-92
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Issue sites pass nonzero counter values; validity is decided by is_valid, so a zero raw value degrades to INVALID rather than forging validity.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs.
    #[inline]
    pub(crate) const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw token value.
    // CEP:WHAT: Returns the raw u64 token value.
    // CEP:WHY: Diagnostics and the state witness need the raw value; explicit conversion marks the boundary.
    // CEP:STATUS: partial
    // CEP:OWNER: civ-maintainer
    // CEP:TICKET: CEP-92
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs.
    #[inline]
    pub const fn as_raw(self) -> u64 {
        self.0
    }

    /// True when the token represents a valid saved register context.
    // CEP:WHAT: Reports whether the token is a valid context stamp.
    // CEP:WHY: The validity predicate is the entire model contract; one total predicate keeps every reader (tests, proofs, the scheduler increment) on one definition.
    // CEP:STATUS: partial
    // CEP:OWNER: civ-maintainer
    // CEP:TICKET: CEP-92
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: Nonzero means valid per the model.
    // CEP:COST: O(1); one comparison.
    // CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs.
    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }
}

impl ThreadTable<'_> {
    /// Reads the resolved thread's context-validity token.
    // CEP:WHAT: Resolves a thread identifier and returns that thread's context-validity token.
    // CEP:WHY: Design.md 3.3 register context: the scheduler increment and diagnostics need to observe which threads hold a saved context; the read passes the fail-closed identifier resolution.
    // CEP:STATUS: partial
    // CEP:OWNER: civ-maintainer
    // CEP:TICKET: CEP-92
    // CEP:FAILURE: Returns InvalidTid, TidEmpty, or StaleTid for unresolvable identifiers; the token value itself is observation, not an error.
    // CEP:ASSUMES: MODEL ONLY: the token stands in for real register state (file header).
    // CEP:COST: O(1) resolution.
    // CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs.
    pub fn context_token(&self, tid: ThreadId) -> Result<ContextToken, ThreadError> {
        let index = self.resolve(tid)?;
        Ok(self.slots[index].context)
    }

    /// Issues the next distinct context-validity token from the table's
    /// monotonic counter.
    // CEP:WHAT: Advances the table's context counter and returns the new nonzero token.
    // CEP:WHY: Descheduling a running thread (block, preemption) must mark that a register context was captured; distinct captures get distinct tokens so a stale token cannot be mistaken for a fresh context.
    // CEP:STATUS: partial
    // CEP:OWNER: civ-maintainer
    // CEP:TICKET: CEP-92
    // CEP:FAILURE: Returns AccountingOverflow when the counter exhausts u64 (declared bound; unreachable within any table lifetime, and typed rather than wrapped).
    // CEP:ASSUMES: MODEL ONLY: the token stands in for real register state (file header); the counter is table-local and never zero after the first issue.
    // CEP:COST: O(1); one checked add.
    // CEP:EVIDENCE: unit test test_migration_tls_and_context in tests/thread_resource_tests.rs.
    pub(crate) fn capture_context(&mut self) -> Result<ContextToken, ThreadError> {
        let next = match self.context_seq.checked_add(1) {
            Some(next) => next,
            None => return Err(ThreadError::AccountingOverflow),
        };
        self.context_seq = next;
        Ok(ContextToken::from_raw(next))
    }
}
