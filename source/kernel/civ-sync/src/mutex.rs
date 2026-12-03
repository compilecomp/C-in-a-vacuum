// CEP:FILE: source/kernel/civ-sync/src/mutex.rs
// CEP:WHAT: The mutex state machine (design.md 3.5 mutexes): Unlocked/Locked{owner, recursion} states, owner-exclusive acquisition, bounded recursion, and fail-closed non-owner unlock and unlock-without-holder paths.
// CEP:WHY: design.md 3.5 requires mutexes with a declared linearization point and memory-ordering semantics; one checked state machine makes ownership violations typed failures instead of state corruption, and the bounded recursion count makes the classic unbounded-recursion defect fail closed.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: lock and try_lock return MutexHeld (other owner) or RecursionLimit; unlock returns NotOwner (non-owner) or NotHeld (unlocked); every error leaves state unchanged; no panic on any input.
// CEP:ASSUMES:
// CEP:PORT-ORDERING: the port's state-word realization is LOCK CMPXCHG/XCHG with Ordering::AcqRel on the acquire compare-exchange and Ordering::Release on the unlock store (ticket CEP-96; decided, recorded here; the instruction sequence itself is the port). Owner ids are opaque u64 thread identifiers with no privileged value; the model is single-owner and deterministic (blocking policy, spinning, and the LOCK CMPXCHG/XCHG realization are the kernel port's scope, ticket CEP-96); RECURSION_LIMIT is 16 and the recursion field is u16, so the limit check makes the increment overflow-free.
// CEP:COST: lock, try_lock, and unlock O(1); every accessor O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-sync/tests/sync_tests.rs; Kani proof proof_mutex_owner_exclusivity; registry entry CS-b23.
// CEP:SECURITY: Ownership is the authority here (threat model TM-2): unlock by any id other than the recorded owner is refused with the state unchanged, so a hostile or buggy caller cannot corrupt another owner's critical section.

//! Mutex state machine.

use crate::error::SyncError;

/// The recursion bound: the maximum number of nested acquisitions by one
/// owner (design.md 3.5 mutex component).
///
/// The `recursion` field counts acquisitions in `[1, RECURSION_LIMIT]`; the
/// `RECURSION_LIMIT + 1`-th nested acquisition fails closed with
/// `SyncError::RecursionLimit` instead of overflowing the counter.
// CEP:WHAT: The named recursion bound constant (16) for the mutex state machine.
// CEP:WHY: Standards Law 7 bans unnamed hard-coded assumptions; the bound must be a named, justified constant, and u16 storage with a 16 limit makes the checked increment overflow-free by construction.
// CEP:STATUS: complete
// CEP:FAILURE: none; the constant is data. Exceeding it at runtime is SyncError::RecursionLimit.
// CEP:ASSUMES: 16 nested acquisitions are sufficient for kernel-internal critical sections; a deeper requirement is a caller defect, not a mutex defect.
// CEP:COST: O(1) comparison against a constant.
// CEP:EVIDENCE: cargo test -p civ-sync test_mutex_recursion_limit; Kani proof proof_mutex_owner_exclusivity.
// CEP:SECURITY: Bounded recursion prevents counter wraparound being used to alias recursion levels.
pub const RECURSION_LIMIT: u16 = 16;

/// The mutex state: unlocked, or locked by one opaque owner with a
/// bounded recursion count (design.md 3.5).
// CEP:WHAT: The two-state mutex state vocabulary: Unlocked and Locked{owner, recursion}.
// CEP:WHY: A closed state set makes every mutex position nameable and every illegal position (unowned release, foreign unlock) a typed failure (the ProcessState pattern); the variant fields name the exact ownership witness for tests and proofs.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Transitions are enforced exclusively by Mutex; enforced by private mutation inside the mutex.
// CEP:COST: O(1) per comparison; Copy type with no drop glue.
// CEP:EVIDENCE: cargo test -p civ-sync mutex suite; Kani proof proof_mutex_owner_exclusivity.
// CEP:SECURITY: The owner field is the ownership authority; it is only written through the checked acquisition paths.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum MutexState {
    /// No owner; acquisition from this state takes the mutex.
    Unlocked,
    /// Held by `owner` with `recursion` nested acquisitions in
    /// `[1, RECURSION_LIMIT]`.
    Locked {
        /// The opaque thread identifier of the owning thread.
        owner: u64,
        /// The number of nested acquisitions by the owner.
        recursion: u16,
    },
}

/// The mutex state machine.
///
/// # State and transitions
///
/// `lock(owner)` and `try_lock(owner)` apply the same transitions; they
/// differ only in how contention is reported (blocking is the caller's
/// policy, per the model boundary):
///
/// * `Unlocked` -> `Locked { owner, 1 }`: success.
/// * `Locked { owner, r }` with `r < RECURSION_LIMIT` -> `Locked { owner,
///   r + 1 }`: recursive success.
/// * `Locked { owner, r }` with `r == RECURSION_LIMIT`: refused with
///   `SyncError::RecursionLimit`, state unchanged.
/// * `Locked { other, .. }` with `other != owner`: `lock` reports
///   `SyncError::MutexHeld` (the would-block signal); `try_lock` reports
///   `Ok(false)`. State is unchanged either way.
///
/// `unlock(owner)`:
///
/// * `Locked { owner, r }` with `r > 1` -> `Locked { owner, r - 1 }`.
/// * `Locked { owner, 1 }` -> `Unlocked`.
/// * `Locked { other, .. }` with `other != owner`: refused with
///   `SyncError::NotOwner`, state unchanged (the non-owner never mutates
///   another owner's mutex).
/// * `Unlocked`: refused with `SyncError::NotHeld`, state unchanged.
///
/// # Linearization points (design.md 3.5, design.md 13.2)
///
/// * `lock`/`try_lock`: the linearization point is the state transition
///   itself (Unlocked -> Locked, or the recursion increment). Intended
///   x86-64 mapping: `LOCK CMPXCHG` on the packed state word, comparing
///   against the Unlocked encoding and swapping in `Locked { owner, 1 }`
///   (a retry loop on failure is the port's scope, ticket CEP-96); the
///   recursive acquisition is a `LOCK CMPXCHG` that compares the owner
///   field and increments the recursion field. Modeled memory-ordering
///   contract: Acquire on the acquisition transition; the acquiring
///   thread's subsequent reads observe every write made before the
///   corresponding release.
/// * `unlock`: the linearization point is the transition to Unlocked (or
///   the recursion decrement). Intended x86-64 mapping: `XCHG` storing
///   the Unlocked encoding (an exchange is implicitly LOCKed on x86-64;
///   a Release store of the Unlocked word also suffices on that
///   architecture; the port records the choice, ticket CEP-96), and
///   `LOCK CMPXCHG` decrementing the recursion field for the recursive
///   case. Modeled contract: Release on the final unlock; the owner's
///   critical-section writes happen-before the next owner's acquisition.
///
/// # Model boundary
///
/// This type models the ownership state machine deterministically.
/// Spinning, queueing, priority inheritance, deadlock detection, real
/// atomic instructions, and cross-CPU interleaving are the kernel port's
/// scope (ticket CEP-96).
// CEP:WHAT: The mutex state machine with owner-exclusive acquisition, bounded recursion, and fail-closed unlock paths.
// CEP:WHY: design.md 3.5 mutexes with the mandated linearization-point declaration; centralizing ownership checks in one machine makes the classic corruption defects (foreign unlock, double unlock, recursion wrap) typed, transactional failures provable by Kani.
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed SyncError instead of panicking; failed operations leave state unchanged; no allocation, no I/O.
// CEP:ASSUMES: Opaque u64 owner ids with no privileged value; single-owner deterministic model (realization is port scope, ticket CEP-96).
// CEP:COST: lock, try_lock, unlock O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in tests/sync_tests.rs; Kani proof proof_mutex_owner_exclusivity (CS-b23).
// CEP:SECURITY: TM-2: a non-owner unlock never mutates the state, so a hostile caller cannot free another thread's critical section or observe its recursion depth through side effects.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Mutex {
    state: MutexState,
}

impl Mutex {
    /// The freshly constructed, unlocked mutex.
    // CEP:WHAT: Constructs the unlocked mutex.
    // CEP:WHY: One named fresh value makes the initialization contract mechanical and matches the ticket lock's constructor.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: cargo test -p civ-sync mutex suite.
    #[inline]
    pub const fn new() -> Self {
        Self {
            state: MutexState::Unlocked,
        }
    }

    /// Applies the acquisition transition for `owner`.
    ///
    /// Takes the mutex when unlocked, recurses when the same owner already
    /// holds it, and reports `SyncError::MutexHeld` when a different owner
    /// holds it. In the real kernel the `MutexHeld` result is the input to
    /// the caller's blocking policy (park and enqueue); this state machine
    /// only computes and applies the transition. See `try_lock` for the
    /// non-blocking result encoding.
    // CEP:ID: CS-a75
    // CEP:WHAT: Applies the mutex acquisition transition: fresh acquisition, bounded recursion, or a typed MutexHeld refusal for a foreign owner, each with unchanged state on refusal.
    // CEP:WHY: design.md 3.5 mutex acquisition with the mandated linearization-point declaration; one transition function makes owner exclusivity and the recursion bound single-gated and provable (harness CS-b23).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns MutexHeld when another owner holds the mutex and RecursionLimit when the owner is at RECURSION_LIMIT; state is unchanged on both; no panic (the guarded recursion increment cannot overflow u16).
    // CEP:ASSUMES: Owner is an opaque u64 thread id; blocking on MutexHeld is the caller's policy (model boundary); the LOCK CMPXCHG realization is the port scope (ticket CEP-96).
    // CEP:COST: O(1); at most two comparisons and one field write.
    // CEP:EVIDENCE: cargo test -p civ-sync test_mutex_owner_exclusivity_and_non_owner_unlock, test_mutex_recursion_limit; Kani proof proof_mutex_owner_exclusivity.
    // CEP:SECURITY: TM-2: a foreign owner's lock attempt never mutates the held state, so contention cannot corrupt the owner's recursion count.
    pub fn lock(&mut self, owner: u64) -> Result<(), SyncError> {
        match self.state {
            MutexState::Unlocked => {
                self.state = MutexState::Locked {
                    owner,
                    recursion: 1,
                };
                Ok(())
            }
            MutexState::Locked {
                owner: held_owner,
                recursion,
            } => self.apply_recursion(held_owner, recursion, owner),
        }
    }

    /// Applies the same acquisition transition as `lock`, encoding
    /// contention as `Ok(false)` instead of an error.
    ///
    /// `Ok(true)`: the mutex was acquired (freshly or recursively).
    /// `Ok(false)`: a different owner holds the mutex; state unchanged.
    /// `Err(SyncError::RecursionLimit)`: the owner is at the recursion
    /// bound; state unchanged.
    // CEP:WHAT: Applies the acquisition transition with the non-blocking result encoding: Ok(true) acquired, Ok(false) contended by another owner, Err at the recursion bound.
    // CEP:WHY: design.md 3.5 mutexes need a try-variant for callers that cannot block; sharing the transition logic with lock keeps the state machine single-sourced so the two entry points cannot drift (standards 23.6.1 no duplicated checks).
    // CEP:STATUS: complete
    // CEP:FAILURE: Ok(false) with unchanged state on foreign contention; Err(RecursionLimit) with unchanged state at the bound; no panic.
    // CEP:ASSUMES: Same state machine as lock; only the contention encoding differs.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_mutex_owner_exclusivity_and_non_owner_unlock.
    // CEP:SECURITY: Identical fail-closed behavior to lock; no additional authority.
    pub fn try_lock(&mut self, owner: u64) -> Result<bool, SyncError> {
        match self.lock(owner) {
            Ok(()) => Ok(true),
            Err(SyncError::MutexHeld) => Ok(false),
            Err(other) => Err(other),
        }
    }

    /// Applies the release transition for `owner`.
    ///
    /// Decrements the recursion count while it is above one, releases to
    /// `Unlocked` at one, refuses a non-owner with `SyncError::NotOwner`,
    /// and refuses an unlocked mutex with `SyncError::NotHeld`. State is
    /// unchanged on every error path.
    // CEP:ID: CS-a76
    // CEP:WHAT: Applies the mutex release transition: recursion decrement, release to Unlocked, or typed refusal for non-owners and for an unlocked mutex, each with unchanged state on refusal.
    // CEP:WHY: design.md 3.5 mutex release with the mandated linearization-point declaration; the owner check is the ownership authority of the primitive, and refusing non-owners keeps a hostile caller from releasing another thread's section (harness CS-b23 pins state-unchanged on refusal).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns NotOwner for a non-owner and NotHeld for an unlocked mutex; state unchanged on both; no panic (the guarded decrement cannot underflow).
    // CEP:ASSUMES: The XCHG/LOCK CMPXCHG realization and the Release handoff edge are the port scope (ticket CEP-96).
    // CEP:COST: O(1); at most two comparisons and one state write.
    // CEP:EVIDENCE: cargo test -p civ-sync test_mutex_owner_exclusivity_and_non_owner_unlock, test_transactionality_matrix; Kani proof proof_mutex_owner_exclusivity.
    // CEP:SECURITY: TM-2: unlock by any id other than the recorded owner is refused with the state byte-for-byte unchanged; the owner's identity is the only key that opens the mutex.
    pub fn unlock(&mut self, owner: u64) -> Result<(), SyncError> {
        match self.state {
            MutexState::Unlocked => Err(SyncError::NotHeld),
            MutexState::Locked {
                owner: held_owner,
                recursion,
            } => {
                if held_owner != owner {
                    return Err(SyncError::NotOwner);
                }
                if recursion > 1 {
                    self.state = MutexState::Locked {
                        owner,
                        recursion: recursion - 1,
                    };
                } else {
                    self.state = MutexState::Unlocked;
                }
                Ok(())
            }
        }
    }

    /// The complete mutex state (for lock debugging and tests).
    // CEP:WHAT: Returns the complete mutex state as a MutexState value.
    // CEP:WHY: Tests, proofs, and lock debugging compare exact states; one Copy accessor keeps the witness total while mutation stays on the checked paths.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one Copy.
    // CEP:EVIDENCE: cargo test -p civ-sync test_mutex_transactionality_matrix.
    #[inline]
    pub const fn state(&self) -> MutexState {
        self.state
    }

    /// The owning thread id, or `None` when unlocked.
    // CEP:WHAT: Returns the current owner id if any.
    // CEP:WHY: Ownership observation without state mutation; derived from the state so the two can never disagree.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_mutex_owner_exclusivity_and_non_owner_unlock.
    #[inline]
    pub const fn owner(&self) -> Option<u64> {
        match self.state {
            MutexState::Unlocked => None,
            MutexState::Locked { owner, .. } => Some(owner),
        }
    }

    /// The current recursion depth: zero when unlocked, else the number of
    /// nested acquisitions in `[1, RECURSION_LIMIT]`.
    // CEP:WHAT: Returns the current recursion depth.
    // CEP:WHY: The recursion bound's observable witness; zero when unlocked keeps the value total.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_mutex_recursion_limit.
    #[inline]
    pub const fn recursion(&self) -> u16 {
        match self.state {
            MutexState::Unlocked => 0,
            MutexState::Locked { recursion, .. } => recursion,
        }
    }

    /// True when some owner holds the mutex.
    // CEP:WHAT: Reports whether the mutex is currently held.
    // CEP:WHY: The held/unheld classification for lock debugging and tests; single-sourced from the state.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total predicate.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync mutex suite.
    #[inline]
    pub const fn is_locked(&self) -> bool {
        matches!(self.state, MutexState::Locked { .. })
    }

    // CEP:WHAT: Applies the recursion-or-refusal branch shared by the acquisition transitions.
    // CEP:WHY: lock and try_lock must apply the identical recursion rule (single-sourced state machine); one private helper carries the bound check and the foreign-owner refusal so the two entry points cannot drift.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns MutexHeld for a foreign owner and RecursionLimit at the bound, both with state unchanged; success increments the recursion field within u16.
    // CEP:ASSUMES: Called only from the acquisition transitions with a currently-locked state.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync test_mutex_recursion_limit; Kani proof proof_mutex_owner_exclusivity.
    fn apply_recursion(
        &mut self,
        held_owner: u64,
        recursion: u16,
        owner: u64,
    ) -> Result<(), SyncError> {
        if held_owner != owner {
            return Err(SyncError::MutexHeld);
        }
        if recursion >= RECURSION_LIMIT {
            return Err(SyncError::RecursionLimit);
        }
        self.state = MutexState::Locked {
            owner,
            recursion: recursion + 1,
        };
        Ok(())
    }
}

impl Default for Mutex {
    // CEP:WHAT: Defaults to the freshly constructed unlocked mutex.
    // CEP:WHY: The conventional Default for a no-argument constructor (clippy new_without_default contract).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-sync mutex suite.
    fn default() -> Self {
        Self::new()
    }
}
