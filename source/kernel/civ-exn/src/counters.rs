// CEP:FILE: source/kernel/civ-exn/src/counters.rs
// CEP:WHAT: The per-thread exception counter registry over caller-provided parallel backing stores: the EXCEPTION_LIMIT named constant, record with its fail-closed fault-storm refusal, the read-only count query, and reset for the successful-delivery path.
// CEP:WHY: design.md 3.7 user exception delivery needs a fault-storm bound: a thread that takes exceptions faster than the delivery path can resolve them must terminate instead of livelocking the kernel (design.md 17.1 failure classes, application and thread crash); a bounded, transactional, saturating registry over caller-owned memory gives the process manager that bound without kernel allocation or globals (CIV-REQ-006).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: new fails closed with InvalidArgument for empty or mismatched backings; record fails closed with TooManyFaults at the delivery limit (the consumer terminates the process, documented) and with RegistryFull when no slot is free; reset fails closed with NotRegistered for unknown tokens; every refusal leaves the registry byte-identical (transactional).
// CEP:ASSUMES: Thread tokens are opaque u64 values with no internal structure (every u64 is accepted, including zero and the maximum); one registry instance owns its backing pair exclusively through the borrow checker; a slot is free exactly when its count is zero, so token storage in a free slot is dead data never matched; the backing counts arrive in any state and are zeroed on construction.
// CEP:COST: O(slots) per record, count, and reset (a linear scan over the caller-provided backing); O(1) memory beyond the two borrows; no allocation.
// CEP:EVIDENCE: test_counters_limit_storm_and_transactional and test_counters_any_token_accepted (including the construction refusals) in source/kernel/civ-exn/tests/exn_tests.rs; Kani harness CS-b40 (bound, transactional refusal, reset).
// CEP:SECURITY: Tokens are untrusted identifiers; lookups never trust the token field of a dead slot, and all refusals are transactional typed failures (design.md CIV-REQ-009).

//! Per-thread exception counters over caller-provided backing.

use crate::error::ExnError;

/// Maximum exceptions recorded for one thread before the fault-storm
/// refusal.
///
/// The sixteen-delivery bound models fault-storm termination: when record
/// refuses with [`ExnError::TooManyFaults`], the consumer (the process
/// manager, design.md 3.2) terminates the process; the registry itself
/// never acts on the refusal.
pub const EXCEPTION_LIMIT: u16 = 16;

/// Per-thread exception counters over two caller-provided parallel backing
/// stores: opaque u64 thread tokens and u16 exception counts.
///
/// A slot is free exactly when its count is zero. `record` claims a free
/// slot for a new token or increments a live slot; a live slot at
/// [`EXCEPTION_LIMIT`] refuses with [`ExnError::TooManyFaults`] and the
/// count stays at the limit (saturating: a count never exceeds the limit).
/// `reset` clears a live slot's count to zero on successful delivery,
/// freeing the slot for any later token.
// CEP:WHAT: The bounded per-thread exception counter registry.
// CEP:WHY: The fault-storm bound is the livelock guard of the user delivery path (design.md 3.7, 17.1); a registry with a machine-checked bound (Kani CS-b40) makes the guard a property, not a convention.
// CEP:STATUS: complete
// CEP:FAILURE: InvalidArgument on invalid backings; TooManyFaults at the limit; RegistryFull with no free slot; NotRegistered on resetting an unknown token; all refusals transactional.
// CEP:ASSUMES: Opaque u64 tokens (all values accepted); exclusive borrow of the backing pair; free iff count zero; counts zeroed at construction.
// CEP:COST: O(slots) per operation; no allocation.
// CEP:EVIDENCE: test_counters_limit_storm_and_transactional and test_counters_any_token_accepted in tests/exn_tests.rs; Kani harness CS-b40.
// CEP:SECURITY: Dead-slot tokens are never matched; refusals change nothing (transactionality asserted in tests and CS-b40).
pub struct ExceptionCounters<'a> {
    /// Opaque thread tokens, parallel to counts; meaningful only in live slots.
    tokens: &'a mut [u64],
    /// Exception counts; zero marks a free slot, EXCEPTION_LIMIT is the ceiling.
    counts: &'a mut [u16],
}

impl<'a> ExceptionCounters<'a> {
    /// Constructs the registry over parallel token and count backings.
    ///
    /// Fails closed with [`ExnError::InvalidArgument`] when either backing
    /// is empty or their lengths differ. The count backing is zeroed, so
    /// every slot starts free regardless of the caller's prior contents.
    // CEP:ID: CS-a109
    // CEP:WHAT: Validates and zero-inits the parallel backing pair.
    // CEP:WHY: Caller-provided memory (CIV-REQ-006) arrives with arbitrary contents; zeroing at construction makes the free-iff-count-zero invariant hold from the first operation without trusting the caller to pre-zero.
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(ExnError::InvalidArgument) on empty or mismatched backings; Ok owns both backings otherwise.
    // CEP:ASSUMES: Both backings outlive the registry borrow; token contents before construction are dead data.
    // CEP:COST: O(slots): one length validation plus one zeroing pass.
    // CEP:EVIDENCE: construction refusals in test_counters_any_token_accepted in tests/exn_tests.rs.
    // CEP:SECURITY: The zeroing pass is the initialization authority; no uninitialized count can be read.
    pub fn new(
        tokens: &'a mut [u64],
        counts: &'a mut [u16],
    ) -> Result<ExceptionCounters<'a>, ExnError> {
        if tokens.is_empty() || tokens.len() != counts.len() {
            return Err(ExnError::InvalidArgument);
        }
        let mut index = 0;
        while index < counts.len() {
            counts[index] = 0;
            index += 1;
        }
        Ok(ExceptionCounters { tokens, counts })
    }

    /// Records one exception for a thread token.
    ///
    /// A live slot for the token increments (saturating at
    /// [`EXCEPTION_LIMIT`]: the increment at the limit refuses with
    /// [`ExnError::TooManyFaults`] and leaves the count unchanged); a new
    /// token claims a free slot at count one; with no free slot the call
    /// refuses with [`ExnError::RegistryFull`]. Every u64 token is
    /// accepted. The consumer of [`ExnError::TooManyFaults`] terminates the
    /// process (fault-storm termination, design.md 17.1).
    // CEP:ID: CS-a106
    // CEP:WHAT: Increments the per-thread exception count or refuses: TooManyFaults at the limit, RegistryFull without a free slot, transactional in both refusals.
    // CEP:WHY: The fault-storm bound is the livelock guard of user delivery (design.md 3.7/17.1); a machine-checked, transactional, saturating increment (Kani CS-b40) makes the bound a property instead of a hope.
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(TooManyFaults) when the live count is at EXCEPTION_LIMIT (count unchanged); Err(RegistryFull) when a new token finds no free slot (registry unchanged); Ok records one exception otherwise.
    // CEP:ASSUMES: Opaque tokens; free iff count zero; the arithmetic is guarded, so no count ever exceeds EXCEPTION_LIMIT and no overflow can occur.
    // CEP:COST: O(slots): at most two linear scans (live match, then free slot).
    // CEP:EVIDENCE: test_counters_limit_storm_and_transactional in tests/exn_tests.rs; Kani harness CS-b40 (bound, transactional refusal, any token).
    // CEP:SECURITY: The TooManyFaults refusal is the fault-storm signal the process manager consumes; refusing without mutation keeps the registry state a sound witness.
    pub fn record(&mut self, token: u64) -> Result<(), ExnError> {
        let mut index = 0;
        while index < self.tokens.len() {
            if self.counts[index] > 0 && self.tokens[index] == token {
                return self.bump(index);
            }
            index += 1;
        }
        match self.free_slot() {
            Some(slot) => {
                self.tokens[slot] = token;
                self.counts[slot] = 1;
                Ok(())
            }
            None => Err(ExnError::RegistryFull),
        }
    }

    /// The recorded exception count for a token, or zero when the token has
    /// no live slot.
    // CEP:WHAT: Queries the live count of one token.
    // CEP:WHY: The delivery consumer and the tests need the read-only witness of the registry state to assert the bound and the reset effect.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total query returning zero for unknown or reset tokens.
    // CEP:ASSUMES: Free slots report zero by the free-iff-count-zero invariant.
    // CEP:COST: O(slots): one linear scan.
    // CEP:EVIDENCE: count assertions across test_counters_limit_storm_and_transactional in tests/exn_tests.rs; Kani harness CS-b40.
    // CEP:SECURITY: Read-only; no token or count is mutable through this path.
    pub fn count(&self, token: u64) -> u16 {
        let mut index = 0;
        while index < self.tokens.len() {
            if self.counts[index] > 0 && self.tokens[index] == token {
                return self.counts[index];
            }
            index += 1;
        }
        0
    }

    /// Resets a live slot to zero, freeing it for any later token.
    ///
    /// Called by the delivery consumer on successful delivery (design.md
    /// 3.7 user exception delivery). Fails closed with
    /// [`ExnError::NotRegistered`] for tokens without a live slot.
    // CEP:ID: CS-a107
    // CEP:WHAT: Clears a live token's count to zero or refuses with NotRegistered, transactional in the refusal.
    // CEP:WHY: Reset-on-delivery is the recovery half of the fault-storm bound: a thread whose exceptions are being delivered successfully must not accumulate toward termination; the typed refusal keeps the ordering (record before reset) explicit.
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(ExnError::NotRegistered) when no live slot holds the token (registry unchanged); Ok frees the slot otherwise.
    // CEP:ASSUMES: The consumer calls reset only after a successful delivery, per the documented obligation.
    // CEP:COST: O(slots): one linear scan.
    // CEP:EVIDENCE: reset assertions in test_counters_limit_storm_and_transactional in tests/exn_tests.rs; Kani harness CS-b40.
    // CEP:SECURITY: Resetting an unregistered token is a typed failure, not a silent no-op, so delivery bookkeeping mistakes surface.
    pub fn reset(&mut self, token: u64) -> Result<(), ExnError> {
        let mut index = 0;
        while index < self.tokens.len() {
            if self.counts[index] > 0 && self.tokens[index] == token {
                self.counts[index] = 0;
                return Ok(());
            }
            index += 1;
        }
        Err(ExnError::NotRegistered)
    }

    /// Increments one live slot with the saturation guard.
    // CEP:WHAT: Guards and performs one live-slot increment.
    // CEP:WHY: The increment is the only arithmetic in the registry; isolating it behind the limit guard makes the no-overflow property a single two-line fact for the Kani bound harness.
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(ExnError::TooManyFaults) at the limit with the count unchanged; Ok increments below it.
    // CEP:ASSUMES: The caller has already matched the slot as live for the token.
    // CEP:COST: O(1): one comparison, one addition.
    // CEP:EVIDENCE: Kani harness CS-b40; test_counters_limit_storm_and_transactional in tests/exn_tests.rs.
    // CEP:SECURITY: The guard precedes the addition; no unchecked arithmetic exists in the registry.
    fn bump(&mut self, index: usize) -> Result<(), ExnError> {
        if self.counts[index] >= EXCEPTION_LIMIT {
            return Err(ExnError::TooManyFaults);
        }
        self.counts[index] += 1;
        Ok(())
    }

    /// The first free slot, or None when every slot is live.
    // CEP:WHAT: Finds the first free slot by the count-zero invariant.
    // CEP:WHY: Claiming needs one deterministic free-slot rule (lowest index) so record is deterministic and the RegistryFull refusal is exact.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total query returning None on a full registry.
    // CEP:ASSUMES: Free iff count zero.
    // CEP:COST: O(slots): one linear scan.
    // CEP:EVIDENCE: RegistryFull assertions in test_counters_limit_storm_and_transactional in tests/exn_tests.rs.
    // CEP:SECURITY: The token field of a free slot is dead data and is never read by this scan.
    fn free_slot(&self) -> Option<usize> {
        let mut index = 0;
        while index < self.counts.len() {
            if self.counts[index] == 0 {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}
