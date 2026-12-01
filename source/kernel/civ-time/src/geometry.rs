// CEP:FILE: source/kernel/civ-time/src/geometry.rs
// CEP:WHAT: The wheel geometry: the level, slot, ring, and horizon constants and the pure placement functions that map a deadline to its level, slot, and flat backing position.
// CEP:WHY: design.md 2.3 requires a bounded timer hierarchy; the slot resolution arithmetic (level-L slot covers WHEEL_SLOTS^L ticks, the horizon is WHEEL_SLOTS^WHEEL_LEVELS) is one closed form shared by schedule, cascade, and expiry, so centralizing it keeps every wheel site addressing the same slot for the same deadline (CIV-REQ-004/005).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; every function is total over its declared domain (remaining below TICK_HORIZON for placement, level and slot in range for addressing).
// CEP:ASSUMES: WHEEL_SLOTS is a power of two equal to 1 << SLOT_SHIFT; placement callers check the horizon first (the fail-closed precondition); the constants are the declared model baseline revisable by the measured selection (ticket CEP-116 scope notes).
// CEP:COST: O(WHEEL_LEVELS) worst case for placement level selection, O(1) for every other function; no allocation, no state.
// CEP:EVIDENCE: slot-resolution and horizon tests in source/kernel/civ-time/tests/time_tests.rs; Kani harnesses in source/kernel/civ-time/src/proofs.rs.
// CEP:SECURITY: The geometry is pure arithmetic on untrusted deadlines; the horizon check that gates placement is the caller's fail-closed obligation, stated in the placement contract.

//! Wheel geometry: levels, slots, rings, and the placement functions.

/// Number of wheel levels (the cascade hierarchy depth).
///
/// Level 0 is the finest level; level `WHEEL_LEVELS - 1` is the
/// coarsest. The wheel's lookahead horizon is
/// `WHEEL_SLOTS^WHEEL_LEVELS` ticks.
// CEP:WHAT: The level count of the timing wheel.
// CEP:WHY: design.md 2.3 timer initialization needs a bounded hierarchy; one named constant keeps the horizon formula (WHEEL_SLOTS^WHEEL_LEVELS = 2^24 ticks) closed-form over named values (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The value 4 is the declared model baseline: four cascade levels keep the per-tick cascade check at three boundary tests while the horizon covers 2^24 ticks.
// CEP:COST: compile-time only; sizes the per-level metadata arrays.
// CEP:EVIDENCE: horizon boundary test test_schedule_rejects_stale_and_beyond_horizon; Kani harnesses in src/proofs.rs.
pub const WHEEL_LEVELS: usize = 4;

/// Number of slots per level (the wheel base).
// CEP:WHAT: The slot count per wheel level.
// CEP:WHY: The slot count is the wheel base of the resolution formula (a level-L slot covers WHEEL_SLOTS^L ticks); a named constant keeps the formula and the bit shift derivation single-sourced (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The value 64 is the declared model baseline (one byte-sized slot index, shift of 6 bits).
// CEP:COST: compile-time only; sizes the per-slot ring metadata.
// CEP:EVIDENCE: slot-resolution assertions in tests/time_tests.rs; Kani harnesses in src/proofs.rs.
pub const WHEEL_SLOTS: usize = 64;

/// Ring capacity of one slot, in timer entries.
// CEP:WHAT: The bounded ring capacity of a single wheel slot.
// CEP:WHY: design.md 3.4 and CIV-REQ-006 require bounded state; the per-slot ring bound is what makes the per-tick expiry cost O(1) (at most SLOT_RING entries can expire in one tick) and the total capacity exact (WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING entries).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition; a full ring rejects the next schedule with TimeError::WheelFull.
// CEP:ASSUMES: The value 4 is the declared model baseline; the per-tick expiry batch and the required output slice size are both this constant.
// CEP:COST: compile-time only; bounds the expiry output requirement (FIRE_CAPACITY).
// CEP:EVIDENCE: capacity tests test_capacity_exhaustion_transactional and test_fifo_order_same_deadline.
pub const SLOT_RING: usize = 4;

/// The base-two logarithm of WHEEL_SLOTS (the slot bits per level).
// CEP:WHAT: The slot-index bit width of one wheel level.
// CEP:WHY: The slot resolution arithmetic is deadline >> (SLOT_SHIFT * level); naming the shift keeps the formula and the const WHEEL_SLOTS consistent by construction (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: WHEEL_SLOTS is a power of two equal to 1 << SLOT_SHIFT.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: slot derivation across the test matrix.
pub const SLOT_SHIFT: u32 = 6;

/// The lookahead horizon of the wheel, in ticks: WHEEL_SLOTS^WHEEL_LEVELS.
///
/// Scheduling formula: a timer whose deadline is `r` ticks ahead is
/// placed at the smallest level `L` with `r < WHEEL_SLOTS^(L+1)`; the
/// largest addressable `r` is one less than this horizon, so
/// deadlines at or beyond the horizon fail closed.
// CEP:WHAT: The wheel lookahead horizon in ticks.
// CEP:WHY: The horizon is the fail-closed bound for untrusted deadlines: it is exact (a deadline at current + TICK_HORIZON - 1 is accepted, current + TICK_HORIZON is rejected with DeadlineBeyondHorizon), and naming it keeps the acceptance test and the documentation one constant (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: At the shipped constants the horizon is 64^4 = 2^24 ticks; the caller maps ticks to wall time (ticket CEP-116).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: boundary test test_schedule_rejects_stale_and_beyond_horizon.
pub const TICK_HORIZON: u64 = 1u64 << (SLOT_SHIFT * WHEEL_LEVELS as u32);

/// The maximum number of timers one wheel tick can expire.
///
/// Every timer due at one tick resides in the single level-zero slot
/// that tick visits, and that slot's ring holds at most `SLOT_RING`
/// entries, so this constant is the exact per-tick expiry bound and
/// the required output slice length.
// CEP:WHAT: The per-tick expiry batch bound.
// CEP:WHY: The on_tick output contract must be sizing guidance the caller can rely on without allocation; the invariant that all due timers share one slot ring makes SLOT_RING the exact bound, stated once here.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The due-invariants hold (all entries in the visited level-zero slot are due; proven by the Kani harnesses).
// CEP:COST: compile-time only.
// CEP:EVIDENCE: FIFO and batch tests in tests/time_tests.rs; Kani harness proof_oneshot_deadline_exact.
pub const FIRE_CAPACITY: usize = SLOT_RING;

/// Total number of slots in the wheel (levels times slots per level).
// CEP:WHAT: The slot metadata count of the wheel.
// CEP:WHY: The heads, lengths, and scans are indexed level-major over this count; one constant keeps the metadata arrays and the scan bounds consistent.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: ring metadata assertions in the state-witness tests.
pub(crate) const SLOT_COUNT: usize = WHEEL_LEVELS * WHEEL_SLOTS;

/// Total number of timer entries the wheel can hold (the backing length).
// CEP:WHAT: The backing-store length of the wheel.
// CEP:WHY: The constructor validates the backing against this exact count; naming it keeps the validation, the generation array, and the capacity statement one constant.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The wheel is the sole owner of the backing for its lifetime.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: backing validation tests in tests/time_tests.rs.
pub(crate) const WHEEL_POSITIONS: usize = SLOT_COUNT * SLOT_RING;

/// Entries owned by one level (its slots times their ring capacity).
// CEP:WHAT: The level region size of the backing store.
// CEP:WHY: Level regions are contiguous slices of the flat backing; one constant keeps every ring operation inside its level's region.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: none.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: ring-confined behavior across the test matrix.
pub(crate) const LEVEL_REGION: usize = WHEEL_SLOTS * SLOT_RING;

/// The lookahead of one level in ticks: WHEEL_SLOTS^(level + 1).
// CEP:WHAT: Computes the full ring span of one wheel level.
// CEP:WHY: The placement rule and the horizon check share the same closed form WHEEL_SLOTS^(L+1); one function keeps the formula single-sourced.
// CEP:STATUS: complete
// CEP:FAILURE: none; total for level below WHEEL_LEVELS (the shift stays inside u64 by construction).
// CEP:ASSUMES: level < WHEEL_LEVELS (enforced by every caller).
// CEP:COST: O(1); one shift.
// CEP:EVIDENCE: placement tests across the matrix.
pub(crate) fn level_lookahead(level: usize) -> u64 {
    1u64 << (SLOT_SHIFT * (level as u32 + 1))
}

/// The smallest level whose ring span covers a remaining-tick count.
// CEP:WHAT: Selects the placement level for a deadline's remaining ticks.
// CEP:WHY: The hierarchical placement rule (smallest L with r < WHEEL_SLOTS^(L+1)) is what bounds every slot's ring work and makes cascade levels decline monotonically; centralizing it keeps schedule, cascade, and re-arm placement identical.
// CEP:STATUS: complete
// CEP:FAILURE: none; total for remaining below TICK_HORIZON (callers check the horizon first, fail closed).
// CEP:ASSUMES: remaining < TICK_HORIZON (the fail-closed precondition of every caller).
// CEP:COST: O(WHEEL_LEVELS); at most four comparisons.
// CEP:EVIDENCE: placement and horizon tests in tests/time_tests.rs.
pub(crate) fn placement_level(remaining: u64) -> usize {
    let mut level = 0;
    while level < WHEEL_LEVELS && remaining >= level_lookahead(level) {
        level += 1;
    }
    level
}

/// The slot index a deadline maps to at one level.
// CEP:WHAT: Extracts the slot index from a deadline at a placement level.
// CEP:WHY: The slot function (D >> (SLOT_SHIFT * L)) & (WHEEL_SLOTS - 1) is the addressing core of the wheel; one function keeps schedule, cascade, and expiry visiting the same slot for the same deadline.
// CEP:STATUS: complete
// CEP:FAILURE: none; total for any deadline and level below WHEEL_LEVELS.
// CEP:ASSUMES: WHEEL_SLOTS is a power of two.
// CEP:COST: O(1); one shift and one mask.
// CEP:EVIDENCE: slot-resolution tests across the matrix.
pub(crate) fn slot_index(deadline: u64, level: usize) -> usize {
    ((deadline >> (SLOT_SHIFT * level as u32)) as usize) & (WHEEL_SLOTS - 1)
}

/// The flat position of a ring slot within the backing store.
// CEP:WHAT: Computes the flat backing index of a slot's ring offset.
// CEP:WHY: Level regions and slot rings are contiguous slices of the flat backing; one addressing function keeps every ring operation inside the slot's owned region (the confinement invariant behind CIV-REQ-004).
// CEP:STATUS: complete
// CEP:FAILURE: none; total for any offset (the modulo confines it).
// CEP:ASSUMES: level < WHEEL_LEVELS and slot < WHEEL_SLOTS (enforced by callers).
// CEP:COST: O(1); two multiplies, an add, and a modulo.
// CEP:EVIDENCE: ring-confined behavior across the test matrix.
pub(crate) fn flat_position(level: usize, slot: usize, offset: usize) -> usize {
    level * LEVEL_REGION + slot * SLOT_RING + offset % SLOT_RING
}

/// The metadata index of a slot (level-major).
// CEP:WHAT: Computes the heads and lengths index of a slot.
// CEP:WHY: The per-slot metadata arrays are level-major like the backing regions; one function keeps ring push, pop, peek, and remove addressing the same metadata cell.
// CEP:STATUS: complete
// CEP:FAILURE: none; total for valid level and slot.
// CEP:ASSUMES: level < WHEEL_LEVELS and slot < WHEEL_SLOTS.
// CEP:COST: O(1).
// CEP:EVIDENCE: ring metadata assertions in the state-witness tests.
pub(crate) fn slot_base(level: usize, slot: usize) -> usize {
    level * WHEEL_SLOTS + slot
}
