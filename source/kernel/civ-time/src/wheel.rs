// CEP:FILE: source/kernel/civ-time/src/wheel.rs
// CEP:WHAT: The hierarchical timing wheel over a caller-provided backing store: four levels of sixty-four bounded slot rings, generation-packed timer identifiers, exact one-shot expiry through eager cascading, periodic re-arm, cancellation, deadline accounting, and the dropped-entry counter for internal capacity overflow.
// CEP:WHY: design.md 2.3 requires timer initialization as a kernel component, design.md 3.4 requires the scheduler tick source, and design.md 16.1 requires time measurement; a bounded, allocation-free wheel with an exact expiry contract (every timer fires exactly at its deadline tick) gives the scheduler a provable tick consumer instead of an unbounded timer list whose worst-case tick cost is unbounded (CIV-REQ-004/005/006).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-117
// CEP:FAILURE: Every fallible public operation returns a typed error (TimeError) instead of panicking, and a rejected schedule, cancel, or tick leaves the wheel byte-identical; internal capacity overflow during cascade or periodic re-arm cannot be rolled back mid-tick, so the affected entry is dropped and counted in overflow_drops (the fail-loud signal, ticket CEP-117 removes the drop path).
// CEP:ASSUMES: Backing length is exactly WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING entries (validated at construction); deadline_tick arguments are untrusted u64 values; one tick is one timer interrupt period owned by the caller (hardware clock drivers are ticket CEP-116); the wheel is single-owner and not Sync or Send beyond the backing store's autotraits; generation counters are u16 and a position vacated 65536 times can re-mint an identifier still held live elsewhere (the residual is recorded in the crate docs, not silently assumed).
// CEP:COST: schedule O(1) (at most WHEEL_LEVELS placement steps plus one ring write); cancel O(WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING) identifier scan (honest cost, ticket CEP-117); on_tick O(1) amortized with worst case O(WHEEL_LEVELS * SLOT_RING) moves at a multi-level cascade tick; next_deadline O(WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING) full scan (honest cost, ticket CEP-118); all allocation-free.
// CEP:EVIDENCE: adversarial tests in source/kernel/civ-time/tests/time_tests.rs; Kani harnesses in source/kernel/civ-time/src/proofs.rs and source/kernel/civ-time/src/proofs_invariants.rs; entries in verification/proof-registry.json.
// CEP:SECURITY: Every deadline and timer identifier is untrusted and fails closed with a typed error; ring indices are reduced into the slot's owned region; all counter arithmetic is saturating or wrapping-with-documentation (design.md CIV-REQ-004/005).

//! Hierarchical timing wheel.

use crate::entry::{FiredTimer, WheelEntry, GENERATION_SHIFT};
use crate::error::TimeError;
use crate::geometry::{
    flat_position, placement_level, slot_base, slot_index, FIRE_CAPACITY, SLOT_COUNT, SLOT_RING,
    SLOT_SHIFT, TICK_HORIZON, WHEEL_LEVELS, WHEEL_POSITIONS, WHEEL_SLOTS,
};

/// Read-only state witness of a wheel: (current tick, timer count,
/// dropped count, per-level counts, heads, lengths, generations,
/// entries).
// CEP:WHAT: Names the state-witness tuple type of the wheel.
// CEP:WHY: The transactionality property compares the full state; one named public alias keeps the witness type single-sourced between the accessor and the test snapshots (the type-complexity factoring).
// CEP:STATUS: complete
// CEP:FAILURE: none; type alias only.
// CEP:ASSUMES: The witness is read-only at every use site.
// CEP:COST: O(1) alias.
// CEP:EVIDENCE: transactionality assertions in tests/time_tests.rs.
pub type WheelState<'a> = (
    u64,
    u16,
    u32,
    [u16; WHEEL_LEVELS],
    [u16; SLOT_COUNT],
    [u16; SLOT_COUNT],
    [u16; WHEEL_POSITIONS],
    &'a [WheelEntry],
);

/// A hierarchical timing wheel over a caller-provided backing store.
///
/// The backing store is one flat slice of exactly
/// `WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING` `WheelEntry` values; level
/// `L` owns the region starting at `L * WHEEL_SLOTS * SLOT_RING`, and
/// slot `s` of level `L` owns `SLOT_RING` consecutive entries inside it,
/// used as a FIFO ring recorded by a head index and a length.
///
/// # Slot resolution arithmetic
///
/// A level-`L` slot has granularity `WHEEL_SLOTS^L` ticks (level 0: one
/// tick per slot visit; level 1: sixty-four; level 2: 4096; level 3:
/// 262144) and the full level-`L` ring spans `WHEEL_SLOTS^(L+1)` ticks.
/// A timer with deadline `D` and `r = D - current` ticks remaining is
/// placed at the smallest `L` with `r < WHEEL_SLOTS^(L+1)`, in slot
/// `(D >> (SLOT_SHIFT * L)) & (WHEEL_SLOTS - 1)`. The wheel's lookahead
/// horizon is `WHEEL_SLOTS^WHEEL_LEVELS = 64^4 = 2^24` ticks; deadlines
/// at or beyond the horizon fail closed.
///
/// # Exact expiry contract
///
/// `on_tick` advances the tick by one, cascades every level whose
/// boundary the new tick crosses (highest level first), then expires the
/// level-zero slot the new tick visits. A one-shot timer scheduled with
/// deadline `D > current` fires exactly once, on the `on_tick` call that
/// advances the counter to `D`: never earlier (expiry requires
/// `deadline <= current`), never later (the cascade of the slot
/// containing `D` at level `L` happens exactly at tick
/// `floor(D / WHEEL_SLOTS^L) * WHEEL_SLOTS^L`, which moves the timer
/// down one level, and by induction it reaches the visited level-zero
/// slot no later than tick `D`). A periodic timer with period `p` fires
/// at every deadline `D + k * p` and never twice in one tick.
// CEP:WHAT: The timing wheel data structure: caller-owned flat backing, per-slot FIFO rings, per-position generations, per-level accounting, the tick counter, and the dropped-entry counter.
// CEP:WHY: design.md 2.3 (timer initialization), 3.4 (scheduler tick source), and 16.1 (time measurement) need a bounded, allocation-free timer store whose tick cost is O(1) amortized and whose expiry is exact; caller-provided backing (CIV-REQ-006) keeps the crate heap-free and host-testable.
// CEP:STATUS: complete
// CEP:FAILURE: none; the structure itself fails only through the typed errors of its methods.
// CEP:ASSUMES: Single-owner discipline (the ticking CPU); the backing length is validated once at construction; deadline and identifier arguments are untrusted.
// CEP:COST: O(1) field access; metadata is 2 * SLOT_COUNT u16 heads and lengths plus WHEEL_POSITIONS u16 generations plus the borrowed slice.
// CEP:EVIDENCE: adversarial tests in tests/time_tests.rs; Kani harnesses in src/proofs.rs and src/proofs_invariants.rs.
// CEP:SECURITY: Fields are crate-visible only for the proof harnesses and the state witness; no field is public, so ring metadata cannot be forged outside the crate.
#[derive(Debug)]
pub struct TimerWheel<'a> {
    pub(crate) entries: &'a mut [WheelEntry],
    pub(crate) generations: [u16; WHEEL_POSITIONS],
    pub(crate) heads: [u16; SLOT_COUNT],
    pub(crate) lens: [u16; SLOT_COUNT],
    pub(crate) level_counts: [u16; WHEEL_LEVELS],
    pub(crate) timer_count: u16,
    pub(crate) current_tick: u64,
    pub(crate) dropped_entries: u32,
}

impl<'a> TimerWheel<'a> {
    /// Validates the backing store, clears every entry, resets every
    /// generation, and builds the empty wheel at tick zero.
    // CEP:ID: CS-a114
    // CEP:WHAT: Constructs an empty timing wheel over a caller-provided backing store of the exact required length.
    // CEP:WHY: All structural validation happens once here so later operations rely on a proven-valid state; the clearing pass discharges the no-stale-entry obligation for caller-supplied memory (byte-identical state comparisons and no disclosure of previous wheel contents).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TimeError::InvalidArgument for any backing length other than WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING (the zero-length and oversized cases included); no state exists on error.
    // CEP:ASSUMES: The caller owns the backing store exclusively for the wheel's lifetime; enforced by the mutable borrow.
    // CEP:COST: O(1) validation plus one O(WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING) clearing pass (1024 entry stores and 1280 counter resets at the shipped constants); allocation-free.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: a wheel over caller-supplied entries cannot guarantee a deterministic fresh state (ring metadata valid, stale entries never observable) without writing every entry once; the construction performs exactly that pass plus O(1) validation. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-time test_fresh_wheel_empty_and_backing_validated.
    // CEP:SECURITY: Backing contents are untrusted; after construction no entry can surface a timer the caller did not schedule.
    pub fn new(backing: &'a mut [WheelEntry]) -> Result<Self, TimeError> {
        if backing.len() != WHEEL_POSITIONS {
            return Err(TimeError::InvalidArgument);
        }
        let mut index = 0;
        while index < backing.len() {
            backing[index] = WheelEntry::empty();
            index += 1;
        }
        Ok(Self {
            entries: backing,
            generations: [0; WHEEL_POSITIONS],
            heads: [0; SLOT_COUNT],
            lens: [0; SLOT_COUNT],
            level_counts: [0; WHEEL_LEVELS],
            timer_count: 0,
            current_tick: 0,
            dropped_entries: 0,
        })
    }

    /// Schedules one timer and returns its opaque identifier.
    ///
    /// The deadline must be strictly in the future and within
    /// `TICK_HORIZON` ticks of the current tick; `period` zero declares a
    /// one-shot, any other value re-arms the timer at multiples of the
    /// period after each expiry; `callback_token` is returned verbatim in
    /// every expiry record for this timer.
    // CEP:ID: CS-a115
    // CEP:WHAT: Places one timer at its deadline with fail-closed validation of the deadline and the target ring capacity, and mints the generation-packed identifier.
    // CEP:WHY: design.md 2.3 and 3.4 need the timer insertion path bounded and typed: O(1) placement (at most WHEEL_LEVELS level steps and one ring write), typed rejections for stale and beyond-horizon deadlines (untrusted u64 input, CIV-REQ-004), and an identifier whose generation field makes reuse fail closed for cancellation (the civ-proc pattern).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TimeError::DeadlineNotFuture when deadline_tick <= current_tick, TimeError::DeadlineBeyondHorizon when the remaining ticks reach TICK_HORIZON, and TimeError::WheelFull when the target slot ring already holds SLOT_RING entries; every rejection leaves the wheel byte-identical (all checks precede the first mutation).
    // CEP:ASSUMES: deadline_tick is an untrusted absolute tick (the caller's tick space); period is in ticks (u16 bounds a period to 65535 ticks, always inside the horizon); the callback token is opaque.
    // CEP:COST: O(1); at most WHEEL_LEVELS placement comparisons, one bounds check, one identifier mint (shift and or), one entry write, four counter updates; allocation-free.
    // CEP:EVIDENCE: cargo test -p civ-time test_schedule_rejects_stale_and_beyond_horizon, test_capacity_exhaustion_transactional; Kani harnesses proof_oneshot_deadline_exact and proof_periodic_rearm_multiples.
    // CEP:SECURITY: The deadline is untrusted and validated before any state change; the identifier mint uses the position's live generation, so identifiers of previously removed timers cannot match the minted one (fail-closed cancel).
    pub fn schedule(
        &mut self,
        deadline_tick: u64,
        period: u16,
        callback_token: u64,
    ) -> Result<u64, TimeError> {
        if deadline_tick <= self.current_tick {
            return Err(TimeError::DeadlineNotFuture);
        }
        let remaining = deadline_tick - self.current_tick;
        if remaining >= TICK_HORIZON {
            return Err(TimeError::DeadlineBeyondHorizon);
        }
        let level = placement_level(remaining);
        let slot = slot_index(deadline_tick, level);
        if usize::from(self.lens[slot_base(level, slot)]) >= SLOT_RING {
            return Err(TimeError::WheelFull);
        }
        let id = self.mint_push(level, slot, deadline_tick, period, callback_token);
        Ok(id)
    }

    /// Cancels one live timer by its opaque identifier.
    ///
    /// The identifier may name a timer that has cascaded to another slot
    /// since scheduling: cancellation resolves by scanning live entries,
    /// so identifier stability across moves is what makes this total.
    /// Removing an entry preserves the FIFO order of the entries left
    /// behind.
    // CEP:ID: CS-a116
    // CEP:WHAT: Resolves an untrusted timer identifier to one live entry, removes it order-preservingly, and advances the position generation.
    // CEP:WHY: design.md 3.4 needs timeout cancellation as a scheduler operation; the resolution must fail closed for stale and forged identifiers (CIV-REQ-004) while staying correct for timers that cascaded between slots, which the id-field scan guarantees.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TimeError::InvalidTimerId when the identifier's position component is outside the backing (a forged or foreign id) and TimeError::TimerNotFound when no live entry holds the identifier (expired, cancelled, or stale generation); both rejections leave the wheel byte-identical.
    // CEP:ASSUMES: The identifier is untrusted (any u64); live identifiers are unique (the generation mechanism's invariant; the u16 wrap residual is documented in the crate docs).
    // CEP:COST: O(WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING) identifier scan (1024 entry reads at the shipped constants) plus O(SLOT_RING) in-ring shift; allocation-free.
    // CEP:OPTIMAL: not-optimal
    // CEP:OPTPROOF: resolving an opaque identifier without per-timer state requires inspecting every live entry of this wheel, so the scan is the representation's lower bound; the implementation performs exactly that scan and no work after a rejection.
    // CEP:OPTNOTE: an O(1) membership structure (intrusive per-timer links owned by the timer creator, or an identifier-keyed map) removes the scan entirely and is tracked as ticket CEP-117.
    // CEP:EVIDENCE: cargo test -p civ-time test_cancel_fail_closed_and_generation_reuse; Kani harness proof_cancel_fail_closed.
    // CEP:SECURITY: A forged or stale identifier fails closed with a typed error; the removal path moves exactly the successors of the removed ring offset, so a cancellation cannot drop a second timer.
    pub fn cancel(&mut self, timer_id: u64) -> Result<(), TimeError> {
        let position = (timer_id >> GENERATION_SHIFT) as usize;
        if position >= WHEEL_POSITIONS {
            return Err(TimeError::InvalidTimerId);
        }
        let found = self.locate(timer_id);
        let (level, slot, offset) = match found {
            Some(location) => location,
            None => return Err(TimeError::TimerNotFound),
        };
        let removed = self.ring_remove(level, slot, offset);
        if removed.is_some() {
            self.level_counts[level] = self.level_counts[level].saturating_sub(1);
            self.timer_count = self.timer_count.saturating_sub(1);
        }
        Ok(())
    }

    /// Advances the wheel by one tick and reports the timers that
    /// expired, in FIFO order, up to the output slice's length.
    ///
    /// The output slice must hold at least `FIRE_CAPACITY` records (the
    /// exact per-tick maximum: every timer due at one tick shares the one
    /// level-zero slot that tick visits, whose ring holds at most
    /// `SLOT_RING` entries); a shorter slice is rejected before any state
    /// change. The tick counter itself must be below `u64::MAX`.
    // CEP:ID: CS-a117
    // CEP:WHAT: Advances one tick: cascades every level whose boundary the new tick crosses, expires the visited level-zero slot FIFO, re-arms periodic timers, and fills the output slice.
    // CEP:WHY: design.md 3.4 names this the scheduler tick source and design.md 2.3 the timer subsystem's heart; the eager-cascade order (highest level first, expiry last) is what makes the expiry contract exact (crate docs) while the per-tick cost stays O(1) amortized with a bounded worst case (CIV-REQ-004/005).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TimeError::TickOverflow when the counter is at u64::MAX (the model's tick domain bound) and TimeError::OutputTooSmall when out holds fewer than FIRE_CAPACITY records; both rejections happen before any mutation and leave the wheel byte-identical. Internal capacity overflow during cascade or re-arm cannot be rolled back mid-tick: the affected entry is dropped and counted in overflow_drops, and a periodic timer whose re-arm was rejected reports rearmed = false (ticket CEP-117).
    // CEP:ASSUMES: The caller owns the tick cadence (hardware clock drivers, ticket CEP-116); out is caller memory of at least FIRE_CAPACITY records; all timers due this tick reside in the visited slot (the wheel invariant the Kani harnesses verify).
    // CEP:COST: O(1) amortized per tick: WHEEL_LEVELS cascade boundary checks, at most SLOT_RING expiries, at most SLOT_RING re-arm insertions; worst case at a tick that crosses every level boundary is WHEEL_LEVELS * SLOT_RING moves plus SLOT_RING expiries (20 entry moves at the shipped constants); allocation-free.
    // CEP:EVIDENCE: cargo test -p civ-time test_level0_oneshot_fires_exactly_at_deadline, test_cascade_delivers_far_deadlines_exactly, test_periodic_rearm_exact_and_drop_counted; Kani harnesses proof_oneshot_deadline_exact, proof_periodic_rearm_multiples, and proof_wheel_accounting_invariants.
    // CEP:SECURITY: The output precondition is checked before any mutation (transactional failure); no identifier outside the wheel can be produced by the expiry path (the Kani conservation premise).
    pub fn on_tick(&mut self, out: &mut [FiredTimer]) -> Result<usize, TimeError> {
        let next = match self.current_tick.checked_add(1) {
            Some(value) => value,
            None => return Err(TimeError::TickOverflow),
        };
        if out.len() < FIRE_CAPACITY {
            return Err(TimeError::OutputTooSmall);
        }
        self.current_tick = next;
        self.cascade_levels(next);
        let fired = self.expire_due(out);
        Ok(fired)
    }

    /// The earliest deadline among live timers, or None when the wheel
    /// is empty.
    ///
    /// The value is the tick at which the next `on_tick` will expire a
    /// timer (equal to the current tick if a straggler is due now).
    // CEP:ID: CS-a118
    // CEP:WHAT: Scans the wheel for the minimum live deadline and returns it.
    // CEP:WHY: design.md 3.4 deadline scheduling and the tick-source integration both need the next timer deadline; the honest full-scan cost is stated here and the optimality gap is a ticket, not a hidden assumption (CIV-REQ-015).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total and returns None exactly when the wheel holds no live timer.
    // CEP:ASSUMES: The deadline space is the caller's absolute tick space; the minimum is over live entries only (dead ring slots are skipped).
    // CEP:COST: O(WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING) full scan (1024 entry reads at the shipped constants); allocation-free.
    // CEP:OPTIMAL: not-optimal
    // CEP:OPTPROOF: a minimum over an unsorted bounded store without auxiliary state requires inspecting every live entry; the implementation performs exactly one pass with no allocation.
    // CEP:OPTNOTE: a deadline heap or a per-slot minimum maintained on insert and remove reduces the query to O(1) or O(WHEEL_LEVELS); tracked as ticket CEP-118 pending the measured selection.
    // CEP:EVIDENCE: cargo test -p civ-time deadline assertions across the matrix.
    // CEP:SECURITY: Leaks only the earliest deadline, which the tick source is entitled to.
    pub fn next_deadline(&self) -> Option<u64> {
        let mut best: Option<u64> = None;
        let mut base = 0;
        while base < SLOT_COUNT {
            let len = usize::from(self.lens[base]);
            let mut offset = 0;
            while offset < len {
                let deadline = self.entry_at(base, offset).deadline;
                let improve = match best {
                    Some(current) => deadline < current,
                    None => true,
                };
                if improve {
                    best = Some(deadline);
                }
                offset += 1;
            }
            base += 1;
        }
        best
    }

    /// The current tick of the wheel (the caller's tick space).
    // CEP:WHAT: Returns the wheel's current tick counter.
    // CEP:WHY: The caller correlates wheel ticks with its own time source (MonotonicTime, design.md 16.1); the accessor is the boundary where the tick becomes observable.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The counter advances only through on_tick.
    // CEP:COST: O(1); one counter read.
    // CEP:EVIDENCE: tick assertions across the test matrix.
    // CEP:SECURITY: Leaks the tick count only.
    #[inline]
    pub fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// The number of live timers in the wheel.
    // CEP:WHAT: Returns the live timer population.
    // CEP:WHY: design.md 16.1 scheduler and timer statistics; an O(1) maintained counter replaces a per-level sum for capacity monitoring.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over the maintained counter.
    // CEP:ASSUMES: The counter changes only on schedule, cancel, expiry, and internal drops; the invariant timer_count == sum of level counts is asserted by the Kani accounting harness.
    // CEP:COST: O(1); one counter read.
    // CEP:EVIDENCE: count assertions across the test matrix; Kani harness proof_wheel_accounting_invariants.
    // CEP:SECURITY: Leaks the population count only.
    #[inline]
    pub fn timer_count(&self) -> u16 {
        self.timer_count
    }

    /// The live entry count of one level.
    // CEP:WHAT: Returns the live timer count of one wheel level.
    // CEP:WHY: design.md 16.1 statistics; per-level counts are the load signal for cascade and capacity tuning during the measured selection (ticket CEP-116 scope notes).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TimeError::LevelOutOfRange when level >= WHEEL_LEVELS; no state is touched.
    // CEP:ASSUMES: The level argument is untrusted (any u8).
    // CEP:COST: O(1); one bounds check and one counter read.
    // CEP:EVIDENCE: per-level assertions across the test matrix.
    // CEP:SECURITY: Untrusted level input fails closed with a typed error.
    pub fn level_count(&self, level: u8) -> Result<u16, TimeError> {
        let index = usize::from(level);
        if index >= WHEEL_LEVELS {
            return Err(TimeError::LevelOutOfRange);
        }
        Ok(self.level_counts[index])
    }

    /// The number of entries dropped by internal capacity or arithmetic
    /// overflow since construction (never reset; a new wheel is the
    /// reset).
    // CEP:WHAT: Returns the dropped-entry counter.
    // CEP:WHY: The mid-tick drop path (cascade or re-arm into a full ring, or a deadline arithmetic overflow at the u64 ceiling) cannot be rolled back transactionally, so the counter is the fail-loud signal the caller must poll after every tick batch (standards Law 6: bounded, named failure instead of a silent loss).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor over the saturating counter.
    // CEP:ASSUMES: The counter never decreases; a nonzero value means at least one timer was lost and the caller's failure policy applies (ticket CEP-117 removes the drop path with a spill area).
    // CEP:COST: O(1); one counter read.
    // CEP:EVIDENCE: drop assertions in test_periodic_rearm_exact_and_drop_counted.
    // CEP:SECURITY: Leaks the aggregate count only, no identifiers.
    #[inline]
    pub fn overflow_drops(&self) -> u32 {
        self.dropped_entries
    }

    /// Complete read-only state witness for the transactionality
    /// property: (current tick, timer count, dropped count, level
    /// counts, heads, lengths, generations, entries).
    // CEP:WHAT: Returns the complete wheel state as a read-only snapshot.
    // CEP:WHY: The transactionality property compares state after a failed operation against state before it, field by field and entry by entry; integration tests sit outside the crate boundary, so one total read-only witness keeps the property checkable without exposing any mutation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The witness is read-only; callers can compare but not mutate.
    // CEP:COST: O(WHEEL_POSITIONS) copy per snapshot (test-side).
    // CEP:EVIDENCE: transactionality assertions in tests/time_tests.rs.
    // CEP:SECURITY: Exposes wheel internals to the test boundary only as a read; no timer is disclosed that the caller did not schedule.
    #[inline]
    pub fn state(&self) -> WheelState<'_> {
        (
            self.current_tick,
            self.timer_count,
            self.dropped_entries,
            self.level_counts,
            self.heads,
            self.lens,
            self.generations,
            self.entries,
        )
    }

    /// Mints the identifier for the ring tail position and stores the
    /// entry there (the caller has verified the ring has room).
    // CEP:WHAT: Mints the generation-packed identifier at a free ring position and pushes the entry with accounting.
    // CEP:WHY: The identifier encoding (flat position above bit GENERATION_SHIFT, live generation below) is the ABA mechanism: every vacancy of a position advances its generation, so a re-minted identifier differs from every identifier previously minted there and still held live (the civ-proc pattern applied to movable entries).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the capacity precondition is the caller's checked obligation (schedule rejects a full ring first).
    // CEP:ASSUMES: The target ring has room; generations wrap after 65536 vacancies of one position (the residual documented in the crate docs).
    // CEP:COST: O(1); one shift, one or, one entry write, three counter updates.
    // CEP:EVIDENCE: identifier round-trip tests in tests/time_tests.rs; Kani harness proof_cancel_fail_closed.
    // CEP:SECURITY: The minted identifier is unique among live identifiers by the generation invariant.
    fn mint_push(
        &mut self,
        level: usize,
        slot: usize,
        deadline: u64,
        period: u16,
        token: u64,
    ) -> u64 {
        let base = slot_base(level, slot);
        let head = usize::from(self.heads[base]);
        let len = usize::from(self.lens[base]);
        let flat = flat_position(level, slot, head + len);
        let id = ((flat as u64) << GENERATION_SHIFT) | u64::from(self.generations[flat]);
        self.entries[flat] = WheelEntry::stored(id, deadline, period, token);
        self.lens[base] = self.lens[base].saturating_add(1);
        self.level_counts[level] = self.level_counts[level].saturating_add(1);
        self.timer_count = self.timer_count.saturating_add(1);
        id
    }

    /// Pushes an existing entry (cascade or re-arm) at its placement
    /// slot, keeping its identifier, and reports placement success.
    // CEP:WHAT: Re-places one entry by its deadline without re-minting the identifier, maintaining level accounting and the drop counter.
    // CEP:WHY: Cascading and periodic re-arm move live timers between slots; the identifier must survive the move (cancel still resolves it), so placement and minting are separate paths.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns false when the target ring is full; the entry is dropped and the dropped-entry counter advances (the caller adjusts the population counter; the drop is fail-loud, ticket CEP-117).
    // CEP:ASSUMES: The entry's deadline is at or after the current tick (the invariant of cascade and re-arm inputs).
    // CEP:COST: O(1); placement walk plus one ring write.
    // CEP:EVIDENCE: cascade and re-arm tests in tests/time_tests.rs.
    // CEP:SECURITY: No new identifier is created, so the fail-closed cancel contract is unaffected.
    fn insert_entry(&mut self, entry: WheelEntry) -> bool {
        let remaining = entry.deadline.saturating_sub(self.current_tick);
        let level = placement_level(remaining);
        let slot = slot_index(entry.deadline, level);
        let placed = self.ring_push(level, slot, entry);
        if placed {
            self.level_counts[level] = self.level_counts[level].saturating_add(1);
        } else {
            self.dropped_entries = self.dropped_entries.saturating_add(1);
        }
        placed
    }

    /// Pops the head entry of a slot ring (FIFO), advancing its
    /// generation.
    // CEP:WHAT: Removes and returns the head entry of one slot ring.
    // CEP:WHY: Expiry and cascade consume rings in FIFO order from the head; the vacancy generation bump is the ABA half of the identifier mechanism.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None when the ring is empty.
    // CEP:ASSUMES: Ring metadata is valid (heads and lengths maintained only by the ring operations).
    // CEP:COST: O(1); one read, one generation bump, two counter updates.
    // CEP:EVIDENCE: FIFO tests in tests/time_tests.rs.
    // CEP:SECURITY: The head index stays inside the slot's region by the modulo in flat_position.
    fn ring_pop(&mut self, level: usize, slot: usize) -> Option<WheelEntry> {
        let base = slot_base(level, slot);
        if self.lens[base] == 0 {
            return None;
        }
        let head = usize::from(self.heads[base]);
        let flat = flat_position(level, slot, head);
        let entry = self.entries[flat];
        self.generations[flat] = self.generations[flat].wrapping_add(1);
        self.heads[base] = ((head + 1) % SLOT_RING) as u16;
        self.lens[base] = self.lens[base].saturating_sub(1);
        Some(entry)
    }

    /// Peeks the head entry of a slot ring without mutating it.
    // CEP:WHAT: Returns the head entry of one slot ring without mutation.
    // CEP:WHY: The expiry loop must test the head's deadline before committing to a pop, so an entry scheduled for a later cycle of the visited slot is never expired early (the never-earlier premise).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None when the ring is empty.
    // CEP:ASSUMES: Ring metadata is valid.
    // CEP:COST: O(1); one read.
    // CEP:EVIDENCE: exactness tests in tests/time_tests.rs; Kani harness proof_oneshot_deadline_exact.
    // CEP:SECURITY: Read-only.
    fn ring_peek(&self, level: usize, slot: usize) -> Option<WheelEntry> {
        let base = slot_base(level, slot);
        if self.lens[base] == 0 {
            return None;
        }
        let head = usize::from(self.heads[base]);
        let flat = flat_position(level, slot, head);
        Some(self.entries[flat])
    }

    /// Removes the entry at one ring offset, shifting successors left to
    /// preserve FIFO order, and advancing the generations of every
    /// vacated position.
    // CEP:WHAT: Removes one ring entry by offset with order-preserving shift.
    // CEP:WHY: Cancellation removes from the middle of a ring; the shift keeps the expiry order of the timers left behind (the FIFO invariant), and the per-vacancy generation bumps keep the identifier mechanism sound under movement.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None when the offset is outside the ring's live length (the caller's locate found it, so this is the internal guard).
    // CEP:ASSUMES: offset < ring length (the caller located the entry at that offset).
    // CEP:COST: O(SLOT_RING); one pass over the remaining entries.
    // CEP:EVIDENCE: cancellation order tests in tests/time_tests.rs.
    // CEP:SECURITY: Exactly the successors of the removed offset move, so a cancel cannot drop a second entry.
    fn ring_remove(&mut self, level: usize, slot: usize, offset: usize) -> Option<WheelEntry> {
        let base = slot_base(level, slot);
        let len = usize::from(self.lens[base]);
        if offset >= len {
            return None;
        }
        let head = usize::from(self.heads[base]);
        let flat = flat_position(level, slot, head + offset);
        let removed = self.entries[flat];
        self.generations[flat] = self.generations[flat].wrapping_add(1);
        self.ring_shift_left(level, slot, offset, len, head);
        self.lens[base] = self.lens[base].saturating_sub(1);
        Some(removed)
    }

    /// Shifts ring entries left over one removed offset.
    // CEP:WHAT: Moves every entry after a removed offset one ring position toward the head.
    // CEP:WHY: The order-preserving removal primitive; bumping the generation of each vacated source keeps every position's mint freshness under churn.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over the declared offsets and lengths.
    // CEP:ASSUMES: offset < len <= SLOT_RING and head < SLOT_RING.
    // CEP:COST: O(SLOT_RING); at most three entry moves.
    // CEP:EVIDENCE: cancellation tests in tests/time_tests.rs.
    // CEP:SECURITY: Movement stays inside the slot's owned region.
    fn ring_shift_left(
        &mut self,
        level: usize,
        slot: usize,
        offset: usize,
        len: usize,
        head: usize,
    ) {
        let mut shift = offset;
        while shift + 1 < len {
            let from = flat_position(level, slot, head + shift + 1);
            let to = flat_position(level, slot, head + shift);
            let moved = self.entries[from];
            self.entries[to] = moved;
            self.generations[from] = self.generations[from].wrapping_add(1);
            shift += 1;
        }
    }

    /// Pushes an entry at a slot ring's tail (the caller has verified
    /// room).
    // CEP:WHAT: Appends one entry at a ring tail.
    // CEP:WHY: The shared insertion primitive of schedule (via mint_push's store) and re-placement; the modulo in flat_position confines the write to the slot's region.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns false when the ring is full (the caller decides the failure policy: typed error at the public boundary, counted drop inside a tick).
    // CEP:ASSUMES: none beyond valid metadata.
    // CEP:COST: O(1); one entry write and one counter update.
    // CEP:EVIDENCE: capacity tests in tests/time_tests.rs.
    // CEP:SECURITY: Write confined to the slot's owned region.
    fn ring_push(&mut self, level: usize, slot: usize, entry: WheelEntry) -> bool {
        let base = slot_base(level, slot);
        if usize::from(self.lens[base]) >= SLOT_RING {
            return false;
        }
        let head = usize::from(self.heads[base]);
        let len = usize::from(self.lens[base]);
        let flat = flat_position(level, slot, head + len);
        self.entries[flat] = entry;
        self.lens[base] = self.lens[base].saturating_add(1);
        true
    }

    /// Reads one live entry by slot and ring offset.
    // CEP:WHAT: Reads the entry at one live ring offset.
    // CEP:WHY: The identifier scan and the deadline scan need a uniform live-entry read that reduces (head + offset) into the slot's region.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the caller guarantees offset < ring length (dead positions are never read).
    // CEP:ASSUMES: offset < the slot ring's live length.
    // CEP:COST: O(1); one read.
    // CEP:EVIDENCE: scan behavior across the test matrix.
    // CEP:SECURITY: Reads only positions the metadata marks live.
    pub(crate) fn entry_at(&self, base: usize, offset: usize) -> WheelEntry {
        let level = base / WHEEL_SLOTS;
        let slot = base % WHEEL_SLOTS;
        let head = usize::from(self.heads[base]);
        self.entries[flat_position(level, slot, head + offset)]
    }

    /// Locates a live entry by identifier, as (level, slot, offset).
    // CEP:WHAT: Scans every live entry for one identifier.
    // CEP:WHY: Cancellation resolves identifiers that may have cascaded away from their home position, so resolution is by the identifier field, not by the packed position (which names only the mint origin).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None exactly when no live entry holds the identifier.
    // CEP:ASSUMES: Live identifiers are unique (the generation invariant).
    // CEP:COST: O(WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING) in the worst case.
    // CEP:EVIDENCE: cancellation tests in tests/time_tests.rs.
    // CEP:SECURITY: Read-only scan.
    fn locate(&self, timer_id: u64) -> Option<(usize, usize, usize)> {
        let mut base = 0;
        while base < SLOT_COUNT {
            if let Some(offset) = self.locate_offset(base, timer_id) {
                return Some((base / WHEEL_SLOTS, base % WHEEL_SLOTS, offset));
            }
            base += 1;
        }
        None
    }

    /// Scans one slot's ring for an identifier.
    // CEP:WHAT: Scans one slot ring's live entries for an identifier match.
    // CEP:WHY: Splitting the per-slot scan keeps each loop body within the statement budget of the CEP block contract while the scan cost stays the declared O(positions).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns None when the slot's ring holds no match.
    // CEP:ASSUMES: none beyond valid metadata.
    // CEP:COST: O(SLOT_RING).
    // CEP:EVIDENCE: cancellation tests in tests/time_tests.rs.
    // CEP:SECURITY: Read-only scan.
    fn locate_offset(&self, base: usize, timer_id: u64) -> Option<usize> {
        let len = usize::from(self.lens[base]);
        let mut offset = 0;
        while offset < len {
            if self.entry_at(base, offset).timer_id == timer_id {
                return Some(offset);
            }
            offset += 1;
        }
        None
    }

    /// Cascades every level whose boundary the new tick crosses, from
    /// the coarsest level down.
    // CEP:WHAT: Runs the per-tick cascade pass over the wheel levels.
    // CEP:WHY: The cascade rule (at tick T with T mod WHEEL_SLOTS^L == 0, drain the level-L slot holding deadlines in [T, T + WHEEL_SLOTS^L)) is the mechanism that moves timers down exactly one level per boundary crossing; running coarsest first lands level-two cascades into slots the level-one pass of the same tick has not yet visited, so no entry misses its boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; an entry whose re-placement target ring is full is dropped and counted (insert_entry policy, ticket CEP-117).
    // CEP:ASSUMES: tick is the already-advanced current tick; the boundary test is a mask against WHEEL_SLOTS^L - 1.
    // CEP:COST: O(WHEEL_LEVELS) boundary checks; O(SLOT_RING) moves per triggering level.
    // CEP:EVIDENCE: cascade exactness tests in tests/time_tests.rs; Kani harness proof_oneshot_deadline_exact.
    // CEP:SECURITY: Movement is confined to the wheel's regions.
    fn cascade_levels(&mut self, tick: u64) {
        let mut level = WHEEL_LEVELS;
        while level > 1 {
            level -= 1;
            let period = 1u64 << (SLOT_SHIFT * level as u32);
            if tick & (period - 1) == 0 {
                let slot = slot_index(tick, level);
                self.cascade_slot(level, slot);
            }
        }
    }

    /// Drains one cascading slot, re-placing every entry one level
    /// lower or more.
    // CEP:WHAT: Pops and re-places every entry of one cascade slot.
    // CEP:WHY: The drained slot's entries all have deadlines within WHEEL_SLOTS^L ticks of the boundary (the placement invariant), so each re-placement strictly descends levels and the expiry contract's induction holds.
    // CEP:STATUS: complete
    // CEP:FAILURE: an entry whose target ring is full is dropped and counted; the population counter is decremented for it (fail-loud, ticket CEP-117).
    // CEP:ASSUMES: The cascade trigger selected this slot at a level boundary.
    // CEP:COST: O(SLOT_RING) pops and insertions.
    // CEP:EVIDENCE: cascade tests in tests/time_tests.rs.
    // CEP:SECURITY: Identifiers are preserved through the move.
    fn cascade_slot(&mut self, level: usize, slot: usize) {
        let base = slot_base(level, slot);
        while usize::from(self.lens[base]) > 0 {
            let entry = match self.ring_pop(level, slot) {
                Some(value) => value,
                None => break,
            };
            self.level_counts[level] = self.level_counts[level].saturating_sub(1);
            let placed = self.insert_entry(entry);
            if !placed {
                self.timer_count = self.timer_count.saturating_sub(1);
            }
        }
    }

    /// Expires the due entries of the visited level-zero slot, FIFO.
    // CEP:WHAT: Pops and reports every due entry of the tick's level-zero slot into the output slice.
    // CEP:WHY: The expiry invariant (the visited slot holds only due entries at the visited tick, and due entries live nowhere else) makes the single-slot drain both exact and O(SLOT_RING); the peek-before-pop guard keeps the never-earlier property even for entries scheduled for a later cycle of the same slot.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; entries beyond the output slice length cannot occur (on_tick's precondition guarantees FIRE_CAPACITY records and the visited ring bounds the due count).
    // CEP:ASSUMES: out holds at least FIRE_CAPACITY records (checked by on_tick).
    // CEP:COST: O(SLOT_RING) pops plus one re-arm insertion per periodic expiry.
    // CEP:EVIDENCE: exactness and FIFO tests in tests/time_tests.rs; Kani harnesses proof_oneshot_deadline_exact and proof_periodic_rearm_multiples.
    // CEP:SECURITY: The slice writes stay inside the caller's buffer by the precondition.
    fn expire_due(&mut self, out: &mut [FiredTimer]) -> usize {
        let slot = slot_index(self.current_tick, 0);
        let mut fired = 0;
        while let Some(record) = self.fire_due_head(slot) {
            if fired < out.len() {
                out[fired] = record;
            }
            fired += 1;
        }
        fired
    }

    /// Fires the head entry of the visited slot when it is due.
    // CEP:WHAT: Tests the visited slot's head for due-ness, pops and reports it with its re-arm outcome.
    // CEP:WHY: Separating the due test from the pop makes the never-earlier property structural: a head whose deadline is after the current tick stops the drain and stays in its ring for the slot's next visit.
    // CEP:STATUS: complete
    // CEP:FAILURE: returns None when the ring is empty or the head is not due.
    // CEP:ASSUMES: The expiry order is FIFO (ring order).
    // CEP:COST: O(1) plus the re-arm insertion.
    // CEP:EVIDENCE: exactness tests in tests/time_tests.rs.
    // CEP:SECURITY: Reports only entries the wheel holds.
    fn fire_due_head(&mut self, slot: usize) -> Option<FiredTimer> {
        let entry = self.ring_peek(0, slot)?;
        if entry.deadline > self.current_tick {
            return None;
        }
        let fired_entry = self.ring_pop(0, slot)?;
        self.level_counts[0] = self.level_counts[0].saturating_sub(1);
        self.timer_count = self.timer_count.saturating_sub(1);
        let rearmed = self.rearm_entry(&fired_entry);
        Some(FiredTimer::filled(
            fired_entry.timer_id,
            fired_entry.callback_token,
            rearmed,
        ))
    }

    /// Re-arms one fired entry at its next period multiple.
    // CEP:WHAT: Computes the re-arm deadline and routes the fired entry back into the wheel, or counts the drop.
    // CEP:WHY: design.md 2.3 periodic timers; the re-arm target is the fired deadline plus the period, clamped to the fire tick so a late-fired straggler re-arms relative to its actual fire time and never into the past (the wrap-safety of the deadline space).
    // CEP:STATUS: complete
    // CEP:FAILURE: a zero period returns false (one-shot by definition); an arithmetic overflow at the u64 deadline ceiling or a full target ring drops the entry and advances the dropped counter (fail-loud, ticket CEP-117).
    // CEP:ASSUMES: period is nonzero on the periodic path (the zero check is first).
    // CEP:COST: O(1) plus the insertion.
    // CEP:EVIDENCE: periodic tests in tests/time_tests.rs; Kani harness proof_periodic_rearm_multiples.
    // CEP:SECURITY: The identifier is preserved, so cancellation of a live periodic timer keeps resolving.
    fn rearm_entry(&mut self, entry: &WheelEntry) -> bool {
        if entry.period == 0 {
            return false;
        }
        let base = entry.deadline.max(self.current_tick);
        match base.checked_add(u64::from(entry.period)) {
            None => {
                self.dropped_entries = self.dropped_entries.saturating_add(1);
                false
            }
            Some(value) => self.rearm_insert(entry, value),
        }
    }

    /// Inserts the re-armed copy of a fired entry at a new deadline.
    // CEP:WHAT: Places the re-armed entry and restores the population count on success.
    // CEP:WHY: The re-armed timer is the same logical timer (identifier preserved), so the population counter that expiry decremented must be restored exactly when the placement succeeds.
    // CEP:STATUS: complete
    // CEP:FAILURE: a full target ring returns false (the drop is already counted by insert_entry).
    // CEP:ASSUMES: deadline is strictly after the current tick (the clamp in rearm_entry).
    // CEP:COST: O(1) plus the insertion.
    // CEP:EVIDENCE: periodic re-arm tests in tests/time_tests.rs.
    // CEP:SECURITY: No new identifier is minted.
    fn rearm_insert(&mut self, entry: &WheelEntry, deadline: u64) -> bool {
        let next = entry.rearmed_at(deadline);
        let placed = self.insert_entry(next);
        if placed {
            self.timer_count = self.timer_count.saturating_add(1);
        }
        placed
    }
}
