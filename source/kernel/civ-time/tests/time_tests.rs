// CEP:FILE: source/kernel/civ-time/tests/time_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the timer and monotonic-time model: construction and empty-wheel behavior with the error taxonomy, stale and beyond-horizon deadline rejection, exact level-zero expiry, cascade delivery across all wheel levels, FIFO batching at one deadline, periodic re-arm with the fail-loud drop path, cancellation with generation reuse, capacity exhaustion transactionality, monotonic wrap safety at the domain boundary, and the clock policy decisions.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 2.3, 3.4, and 16.1 make exact expiry, fail-closed identifiers, and wrap-safe order the properties the dispatcher must see pinned before it trusts the tick source.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for leaked backings and snapshots, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation); the level-three cascade scenario drives 262144 model ticks.
// CEP:EVIDENCE: cargo test -p civ-time output.
// CEP:SECURITY: Scenarios model adversarial callers: stale deadlines, beyond-horizon deadlines, forged and stale identifiers, saturated slot rings, undersized expiry buffers, antipodal timestamps.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-time TimerWheel, MonotonicTime, ClockPolicy, TimeError taxonomy
// CEP:TEST-QUOTA: 10 scenarios per change; Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%); happy paths are embedded in the expiry and cascade scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-time output

//! Adversarial tests for the timer and monotonic-time model.

use civ_time::mono::HALF_DOMAIN;
use civ_time::policy::{POLICY_LEVELS, SLICE_BASE, SLICE_MIN};
use civ_time::{
    ClockPolicy, FiredTimer, MonotonicTime, TimeError, TimerWheel, WheelEntry, FIRE_CAPACITY,
    SLOT_RING, TICK_HORIZON, WHEEL_LEVELS, WHEEL_SLOTS,
};

const TOKEN_A: u64 = 7;
const TOKEN_B: u64 = 9;
const TOKEN_C: u64 = 11;
const TOKEN_D: u64 = 13;
const PERIOD_SHORT: u16 = 3;
const PERIOD_COUNT: u16 = 3;
const NEAR_DEADLINE: u64 = 5;
const LEVEL_ONE_BASE: u64 = WHEEL_SLOTS as u64;
const LEVEL_ONE_DEADLINE: u64 = LEVEL_ONE_BASE + NEAR_DEADLINE;
const LEVEL_TWO_BASE: u64 = (WHEEL_SLOTS * WHEEL_SLOTS) as u64;
const LEVEL_TWO_DEADLINE: u64 = LEVEL_TWO_BASE + NEAR_DEADLINE;
const LEVEL_THREE_BASE: u64 = (WHEEL_SLOTS * WHEEL_SLOTS * WHEEL_SLOTS) as u64;
const LEVEL_THREE_DEADLINE: u64 = LEVEL_THREE_BASE + NEAR_DEADLINE;
const EXTRA_TICKS: u64 = 3;
const ONE_TICK: u64 = 1;
const ZERO_TOKEN: u64 = 0;
const ZERO_PERIOD: u16 = 0;
const NO_FIRE: usize = 0;
const ONE_FIRE: usize = 1;
const FULL_RING: usize = SLOT_RING;
const RING_INDEX_TWO: usize = 2;
const RING_INDEX_THREE: usize = 3;
const FORGED_POSITION: u64 = ((WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING) as u64) << 16;
const BACKING_SLOTS: usize = WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING;
const SMALL_BACKING: usize = 1;
const STORM_WINDOW: u16 = 8;
const STORM_GAP: u64 = 4;
const STORM_EDGE: u64 = 8;
const STORM_LATE: u64 = 9;
const SLICE_LEVEL_TOP: u8 = 0;
const SLICE_LEVEL_ONE: u8 = 1;
const SLICE_LEVEL_TWO: u8 = 2;
const SLICE_LEVEL_THREE: u8 = 3;
const SLICE_LEVEL_FLOOR: u8 = 4;
const SLICE_BEYOND: u8 = POLICY_LEVELS;
const SLICE_FAR: u8 = 255;
const SLICE_ONE: u16 = SLICE_BASE >> 1;
const SLICE_TWO: u16 = SLICE_ONE >> 1;
const SLICE_THREE: u16 = SLICE_TWO >> 1;
const ONE_NANO: u64 = 1;
const TWO_NANOS: u64 = ONE_NANO + ONE_NANO;
const TEN_NANOS: u64 = 10;
const NINE_NANOS: u64 = TEN_NANOS - ONE_NANO;
const FIVE_NANOS: u64 = 5;
const ELEVEN_NANOS: u64 = TEN_NANOS + ONE_NANO;
const STORM_WRAP_PREVIOUS: u64 = u64::MAX - STORM_GAP;

/// Owned copy of the complete wheel state for transactionality asserts.
// CEP:WHAT: Defines the owned snapshot type of the wheel state witness.
// CEP:WHY: The transactionality property compares the full state including generations, so the snapshot owns a copy of every component behind one named type.
// CEP:STATUS: complete
// CEP:FAILURE: none; type alias only.
// CEP:ASSUMES: Host test target; test-side allocation only.
// CEP:COST: O(BACKING_SLOTS) per snapshot value.
// CEP:EVIDENCE: transactionality assertions across the matrix.
type OwnedState = (
    u64,
    u16,
    u32,
    [u16; WHEEL_LEVELS],
    [u16; WHEEL_LEVELS * WHEEL_SLOTS],
    [u16; WHEEL_LEVELS * WHEEL_SLOTS],
    [u16; WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING],
    Vec<WheelEntry>,
);

/// Builds a fresh wheel over a leaked backing store of the required size.
// CEP:WHAT: Builds a fresh timing wheel over a leaked backing store.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned wheel memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: O(BACKING_SLOTS) construction pass per call; test-side only.
// CEP:EVIDENCE: cargo test -p civ-time suite build.
fn build() -> TimerWheel<'static> {
    let backing: &'static mut [WheelEntry] =
        Box::leak(vec![WheelEntry::empty(); BACKING_SLOTS].into_boxed_slice());
    TimerWheel::new(backing).expect("test configuration must be structurally valid")
}

/// Copies the wheel state witness into an owned snapshot.
// CEP:WHAT: Copies the state witness into an owned snapshot for later comparison.
// CEP:WHY: The transactionality property must compare state across a mutation; an owned copy (test-side allocation only) holds the before-state while the wheel is mutably borrowed.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-side allocation only.
// CEP:COST: O(BACKING_SLOTS) per snapshot; test-side only.
// CEP:EVIDENCE: cargo test -p civ-time transactionality assertions across the matrix.
fn snapshot(wheel: &TimerWheel<'_>) -> OwnedState {
    let (tick, count, drops, levels, heads, lens, generations, entries) = wheel.state();
    (
        tick,
        count,
        drops,
        levels,
        heads,
        lens,
        generations,
        entries.to_vec(),
    )
}

/// Drives the wheel until its tick reaches a target, collecting every
/// fired record with its fire tick.
// CEP:WHAT: Advances a wheel to a target tick and returns every fired record with its fire tick.
// CEP:WHY: Exactness assertions need the (tick, record) pairs of every expiry across a driven range; one driver keeps the fire bookkeeping identical in every scenario.
// CEP:STATUS: complete
// CEP:FAILURE: Aborts the test run if the wheel reports a typed tick failure.
// CEP:ASSUMES: Host test target; the target is at or after the current tick.
// CEP:COST: O(target - current) ticks; test-side only.
// CEP:EVIDENCE: exactness and cascade scenarios across the matrix.
fn drive_to(wheel: &mut TimerWheel<'_>, target: u64) -> Vec<(u64, FiredTimer)> {
    let mut fired = Vec::new();
    let mut out = [FiredTimer::empty(); FIRE_CAPACITY];
    while wheel.current_tick() < target {
        let count = wheel
            .on_tick(&mut out)
            .expect("tick must advance in bounds");
        collect_fired(wheel.current_tick(), count, &out, &mut fired);
    }
    fired
}

/// Records the fired entries of one tick into the driver's vector.
// CEP:WHAT: Copies one tick's fired records with their fire tick.
// CEP:WHY: Splitting the per-tick copy keeps the driver loop small while the record order (FIFO) is preserved.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: count is at most out.len().
// CEP:COST: O(count).
// CEP:EVIDENCE: exactness and cascade scenarios across the matrix.
fn collect_fired(tick: u64, count: usize, out: &[FiredTimer], fired: &mut Vec<(u64, FiredTimer)>) {
    let mut index = 0;
    while index < count {
        fired.push((tick, out[index]));
        index += 1;
    }
}

#[test]
// CEP:ID: CS-c92
// CEP:WHAT: Rejects structurally invalid backing stores, pins the empty-wheel contract (no deadline, zero counters, zero per-level counts, tick zero), rejects undersized expiry buffers, and pins the TimeError taxonomy's display strings.
// CEP:WHY: Fail-closed construction and the empty-witness contract are the properties every dispatcher depends on first; the display strings keep the fixed diagnostics from drifting (standards Law 8).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-time test_fresh_wheel_empty_and_backing_validated.
fn test_fresh_wheel_empty_and_backing_validated() {
    let mut empty: [WheelEntry; 0] = [];
    assert_eq!(
        TimerWheel::new(&mut empty).unwrap_err(),
        TimeError::InvalidArgument
    );
    let mut small = vec![WheelEntry::empty(); SMALL_BACKING];
    assert_eq!(
        TimerWheel::new(&mut small).unwrap_err(),
        TimeError::InvalidArgument
    );
    let mut large = vec![WheelEntry::empty(); BACKING_SLOTS + SMALL_BACKING];
    assert_eq!(
        TimerWheel::new(&mut large).unwrap_err(),
        TimeError::InvalidArgument
    );

    let mut wheel = build();
    assert_eq!(wheel.next_deadline(), None);
    assert_eq!(wheel.timer_count(), 0);
    assert_eq!(wheel.overflow_drops(), 0);
    assert_eq!(wheel.current_tick(), ZERO_TOKEN);
    assert_eq!(wheel.level_count(SLICE_LEVEL_TOP), Ok(0));
    let mut out = [FiredTimer::empty(); FIRE_CAPACITY];
    assert_eq!(wheel.on_tick(&mut out), Ok(NO_FIRE));
    let mut tiny = [FiredTimer::empty(); SLOT_RING - 1];
    assert_eq!(
        wheel.on_tick(&mut tiny).unwrap_err(),
        TimeError::OutputTooSmall
    );
    assert_eq!(wheel.current_tick(), ONE_TICK);

    assert_eq!(
        TimeError::InvalidArgument.to_string(),
        "invalid argument for the time model"
    );
    assert_eq!(
        TimeError::DeadlineNotFuture.to_string(),
        "deadline is not in the future"
    );
    assert_eq!(
        TimeError::DeadlineBeyondHorizon.to_string(),
        "deadline is beyond the wheel lookahead horizon"
    );
    assert_eq!(
        TimeError::WheelFull.to_string(),
        "timer slot ring has no free entry"
    );
    assert_eq!(
        TimeError::OutputTooSmall.to_string(),
        "expiry output slice is too small"
    );
    assert_eq!(
        TimeError::InvalidTimerId.to_string(),
        "timer id is not addressable by this wheel"
    );
    assert_eq!(
        TimeError::TimerNotFound.to_string(),
        "timer id is not a live timer"
    );
    assert_eq!(
        TimeError::LevelOutOfRange.to_string(),
        "level index outside the configured levels"
    );
    assert_eq!(
        TimeError::TickOverflow.to_string(),
        "tick counter exhausted the u64 domain"
    );
    assert_eq!(
        TimeError::ReArmTooEarly.to_string(),
        "re-arm arrived inside the storm-guard window"
    );
}

#[test]
// CEP:ID: CS-c93
// CEP:WHAT: Rejects stale deadlines and deadlines at or beyond the horizon exactly at the boundary, leaving the wheel byte-identical after every rejection.
// CEP:WHY: Untrusted deadline arguments are the primary adversarial input of the timer path; the exact horizon boundary (TICK_HORIZON - 1 accepted, TICK_HORIZON rejected) and the transactionality guarantee must hold together (CIV-REQ-004).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the horizon boundary is taken from tick zero.
// CEP:COST: offline test execution; one full snapshot comparison.
// CEP:EVIDENCE: cargo test -p civ-time test_schedule_rejects_stale_and_beyond_horizon.
fn test_schedule_rejects_stale_and_beyond_horizon() {
    let mut wheel = build();
    assert_eq!(
        wheel
            .schedule(ZERO_TOKEN, PERIOD_SHORT, TOKEN_A)
            .unwrap_err(),
        TimeError::DeadlineNotFuture
    );
    let before = snapshot(&wheel);
    assert_eq!(
        wheel
            .schedule(wheel.current_tick(), PERIOD_SHORT, TOKEN_A)
            .unwrap_err(),
        TimeError::DeadlineNotFuture
    );
    assert_eq!(
        wheel
            .schedule(TICK_HORIZON, PERIOD_SHORT, TOKEN_A)
            .unwrap_err(),
        TimeError::DeadlineBeyondHorizon
    );
    assert_eq!(
        wheel
            .schedule(TICK_HORIZON + ONE_TICK, PERIOD_SHORT, TOKEN_A)
            .unwrap_err(),
        TimeError::DeadlineBeyondHorizon
    );
    assert_eq!(snapshot(&wheel), before);

    let accepted = wheel.schedule(TICK_HORIZON - ONE_TICK, ZERO_PERIOD, TOKEN_B);
    assert!(accepted.is_ok());
    assert_eq!(wheel.timer_count(), ONE_FIRE as u16);
    let second = wheel.schedule(TICK_HORIZON - ONE_TICK, PERIOD_SHORT, TOKEN_C);
    assert!(second.is_ok());
    assert_eq!(wheel.timer_count(), (ONE_FIRE + ONE_FIRE) as u16);
    assert_eq!(
        wheel.level_count(SLICE_LEVEL_THREE),
        Ok((ONE_FIRE + ONE_FIRE) as u16)
    );
}

#[test]
// CEP:ID: CS-c94
// CEP:WHAT: Pins the level-zero one-shot contract: no fire before the deadline, exactly one fire on the tick that reaches the deadline with the scheduled identifier and token, no fire after, and the wheel empty afterwards.
// CEP:WHY: The exact expiry contract is the property every timeout path depends on; the level-zero window is its finest granularity and must be exact at both edges (never earlier, never later).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the deadline is inside the level-zero window.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-time test_level0_oneshot_fires_exactly_at_deadline.
fn test_level0_oneshot_fires_exactly_at_deadline() {
    let mut wheel = build();
    let id = wheel
        .schedule(NEAR_DEADLINE, ZERO_PERIOD, TOKEN_A)
        .expect("level-zero deadline must be accepted");
    assert_eq!(wheel.next_deadline(), Some(NEAR_DEADLINE));
    assert_eq!(wheel.timer_count(), ONE_FIRE as u16);
    assert_eq!(wheel.level_count(SLICE_LEVEL_TOP), Ok(ONE_FIRE as u16));

    let fired = drive_to(&mut wheel, NEAR_DEADLINE - ONE_TICK);
    assert_eq!(fired.len(), NO_FIRE);
    assert_eq!(wheel.next_deadline(), Some(NEAR_DEADLINE));

    let fired = drive_to(&mut wheel, NEAR_DEADLINE + EXTRA_TICKS);
    assert_eq!(fired.len(), ONE_FIRE);
    assert_eq!(fired[0].0, NEAR_DEADLINE);
    assert_eq!(fired[0].1.timer_id(), id);
    assert_eq!(fired[0].1.callback_token(), TOKEN_A);
    assert!(!fired[0].1.rearmed());
    assert_eq!(wheel.timer_count(), 0);
    assert_eq!(wheel.next_deadline(), None);
    assert_eq!(wheel.overflow_drops(), 0);
}

#[test]
// CEP:ID: CS-c95
// CEP:WHAT: Pins cascade delivery across level one, level two, and level three: a one-shot deadline in each level's window fires exactly once at exactly its deadline tick after crossing every intermediate cascade boundary.
// CEP:WHY: The cascade mechanism is the wheel's correctness core; a timer that misses its boundary would fire late, and one that cascades to the visited slot early could fire early; driving the full tick range to each deadline pins both directions at every level.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the level-three scenario drives 262144 model ticks.
// CEP:COST: offline test execution; O(deadline) ticks per scenario.
// CEP:EVIDENCE: cargo test -p civ-time test_cascade_delivers_far_deadlines_exactly.
fn test_cascade_delivers_far_deadlines_exactly() {
    let mut wheel = build();
    let near_id = wheel
        .schedule(LEVEL_ONE_DEADLINE, ZERO_PERIOD, TOKEN_A)
        .expect("level-one deadline must be accepted");
    assert_eq!(wheel.level_count(SLICE_LEVEL_ONE), Ok(ONE_FIRE as u16));
    let fired = drive_to(&mut wheel, LEVEL_ONE_DEADLINE + EXTRA_TICKS);
    assert_eq!(fired.len(), ONE_FIRE);
    assert_eq!(fired[0].0, LEVEL_ONE_DEADLINE);
    assert_eq!(fired[0].1.timer_id(), near_id);
    assert_eq!(wheel.timer_count(), 0);

    let mut wheel = build();
    let mid_id = wheel
        .schedule(LEVEL_TWO_DEADLINE, ZERO_PERIOD, TOKEN_B)
        .expect("level-two deadline must be accepted");
    assert_eq!(wheel.level_count(SLICE_LEVEL_TWO), Ok(ONE_FIRE as u16));
    let fired = drive_to(&mut wheel, LEVEL_TWO_DEADLINE + EXTRA_TICKS);
    assert_eq!(fired.len(), ONE_FIRE);
    assert_eq!(fired[0].0, LEVEL_TWO_DEADLINE);
    assert_eq!(fired[0].1.timer_id(), mid_id);

    let mut wheel = build();
    let far_id = wheel
        .schedule(LEVEL_THREE_DEADLINE, ZERO_PERIOD, TOKEN_C)
        .expect("level-three deadline must be accepted");
    assert_eq!(wheel.level_count(SLICE_LEVEL_THREE), Ok(ONE_FIRE as u16));
    let fired = drive_to(&mut wheel, LEVEL_THREE_DEADLINE + EXTRA_TICKS);
    assert_eq!(fired.len(), ONE_FIRE);
    assert_eq!(fired[0].0, LEVEL_THREE_DEADLINE);
    assert_eq!(fired[0].1.timer_id(), far_id);
    assert_eq!(wheel.overflow_drops(), 0);
    assert_eq!(wheel.timer_count(), 0);
}

#[test]
// CEP:ID: CS-c96
// CEP:WHAT: Pins FIFO expiry order and the exact per-tick batch: timers sharing one deadline fire in schedule order in a single on_tick call, filling the output slice up to FIRE_CAPACITY records.
// CEP:WHY: design.md 3.4 expiry dispatch consumes batches; the FIFO order and the batch bound (the shared level-zero slot ring) are the observable contract of one tick.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; same-deadline timers share one level-zero slot ring by construction.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-time test_fifo_order_same_deadline.
fn test_fifo_order_same_deadline() {
    let mut wheel = build();
    let first = wheel
        .schedule(NEAR_DEADLINE, ZERO_PERIOD, TOKEN_A)
        .expect("first same-deadline timer");
    let second = wheel
        .schedule(NEAR_DEADLINE, ZERO_PERIOD, TOKEN_B)
        .expect("second same-deadline timer");
    let third = wheel
        .schedule(NEAR_DEADLINE, ZERO_PERIOD, TOKEN_C)
        .expect("third same-deadline timer");
    let fourth = wheel
        .schedule(NEAR_DEADLINE, ZERO_PERIOD, TOKEN_D)
        .expect("fourth same-deadline timer");
    assert_eq!(wheel.timer_count(), FULL_RING as u16);
    assert_eq!(wheel.next_deadline(), Some(NEAR_DEADLINE));
    drive_to(&mut wheel, NEAR_DEADLINE - ONE_TICK);

    let mut out = [FiredTimer::empty(); FIRE_CAPACITY];
    let count = wheel.on_tick(&mut out).expect("batch tick");
    assert_eq!(count, FULL_RING);
    assert_eq!(out[0].timer_id(), first);
    assert_eq!(out[0].callback_token(), TOKEN_A);
    assert_eq!(out[1].timer_id(), second);
    assert_eq!(out[1].callback_token(), TOKEN_B);
    assert_eq!(out[RING_INDEX_TWO].timer_id(), third);
    assert_eq!(out[RING_INDEX_THREE].timer_id(), fourth);
    assert_eq!(wheel.timer_count(), 0);

    let overflow = wheel.on_tick(&mut out).expect("post-batch tick");
    assert_eq!(overflow, NO_FIRE);
}

#[test]
// CEP:ID: CS-c97
// CEP:WHAT: Pins periodic re-arm at exact period multiples with a stable identifier, and the fail-loud drop path: a periodic re-arm into a full target ring reports rearmed false and advances the dropped-entry counter.
// CEP:WHY: design.md 2.3 periodic timers must fire at period multiples exactly once per multiple; the capacity-constrained re-arm is the one non-transactional failure class and must be visible per record and in the pollable counter, not silent.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the drop scenario pre-loads the re-arm target slot ring to capacity.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-time test_periodic_rearm_exact_and_drop_counted.
fn test_periodic_rearm_exact_and_drop_counted() {
    let mut wheel = build();
    let id = wheel
        .schedule(u64::from(PERIOD_SHORT), PERIOD_SHORT, TOKEN_A)
        .expect("periodic timer");
    let fired = drive_to(&mut wheel, u64::from(PERIOD_SHORT * PERIOD_COUNT));
    assert_eq!(fired.len(), usize::from(PERIOD_COUNT));
    assert_eq!(fired[0].0, u64::from(PERIOD_SHORT));
    assert_eq!(fired[1].0, u64::from(PERIOD_SHORT * 2));
    assert_eq!(
        fired[RING_INDEX_TWO].0,
        u64::from(PERIOD_SHORT * PERIOD_COUNT)
    );
    assert!(fired.iter().all(|record| record.1.timer_id() == id));
    assert!(fired.iter().all(|record| record.1.rearmed()));
    assert_eq!(wheel.timer_count(), ONE_FIRE as u16);
    assert_eq!(wheel.overflow_drops(), 0);

    assert_eq!(wheel.cancel(id), Ok(()));
    let fired = drive_to(
        &mut wheel,
        u64::from(PERIOD_SHORT * PERIOD_COUNT + PERIOD_SHORT),
    );
    assert_eq!(fired.len(), NO_FIRE);
    assert_eq!(wheel.timer_count(), 0);

    let mut wheel = build();
    let target = NEAR_DEADLINE + u64::from(PERIOD_SHORT);
    let blocker = wheel
        .schedule(target, ZERO_PERIOD, TOKEN_D)
        .expect("re-arm target blocker");
    let first_periodic = wheel
        .schedule(NEAR_DEADLINE, PERIOD_SHORT, TOKEN_A)
        .expect("first periodic");
    let second_periodic = wheel
        .schedule(NEAR_DEADLINE, PERIOD_SHORT, TOKEN_B)
        .expect("second periodic");
    let third_periodic = wheel
        .schedule(NEAR_DEADLINE, PERIOD_SHORT, TOKEN_C)
        .expect("third periodic");
    let fourth_periodic = wheel
        .schedule(NEAR_DEADLINE, PERIOD_SHORT, TOKEN_D)
        .expect("fourth periodic");
    assert_eq!(wheel.timer_count(), (FULL_RING + ONE_FIRE) as u16);
    drive_to(&mut wheel, NEAR_DEADLINE - ONE_TICK);
    let mut out = [FiredTimer::empty(); FIRE_CAPACITY];
    let count = wheel.on_tick(&mut out).expect("drop-scenario tick");
    assert_eq!(count, FULL_RING);
    assert!(out[0].rearmed());
    assert!(out[1].rearmed());
    assert!(out[RING_INDEX_TWO].rearmed());
    assert!(!out[RING_INDEX_THREE].rearmed());
    assert_eq!(wheel.overflow_drops(), ONE_FIRE as u32);
    assert_eq!(wheel.timer_count(), FULL_RING as u16);
    let fired = drive_to(&mut wheel, target);
    assert_eq!(fired.len(), FULL_RING);
    assert_eq!(
        fired
            .iter()
            .filter(|record| record.1.timer_id() == blocker)
            .count(),
        ONE_FIRE
    );
    assert_eq!(
        fired
            .iter()
            .filter(|record| record.1.timer_id() == first_periodic)
            .count(),
        ONE_FIRE
    );
    assert_eq!(
        fired
            .iter()
            .filter(|record| record.1.timer_id() == second_periodic)
            .count(),
        ONE_FIRE
    );
    assert_eq!(
        fired
            .iter()
            .filter(|record| record.1.timer_id() == third_periodic)
            .count(),
        ONE_FIRE
    );
    assert_eq!(
        fired
            .iter()
            .filter(|record| record.1.timer_id() == fourth_periodic)
            .count(),
        NO_FIRE
    );
}

#[test]
// CEP:ID: CS-c98
// CEP:WHAT: Pins cancellation semantics: forged position components fail closed with InvalidTimerId, absent and stale identifiers fail with TimerNotFound, a cancelled timer never fires, an identifier survives a cascade move and still cancels, and a slot freed by expiry is reusable while the stale identifier keeps failing closed.
// CEP:WHY: The generation-packed identifier mechanism is the security boundary of the timer API (CIV-REQ-004): untrusted u64 identifiers must resolve to the one live timer they name or fail closed, across position movement, expiry, and slot reuse.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the moved-timer scenario crosses a level-one cascade boundary before cancellation.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-time test_cancel_fail_closed_and_generation_reuse.
fn test_cancel_fail_closed_and_generation_reuse() {
    let mut wheel = build();
    assert_eq!(
        wheel.cancel(FORGED_POSITION).unwrap_err(),
        TimeError::InvalidTimerId
    );
    assert_eq!(wheel.cancel(TOKEN_A).unwrap_err(), TimeError::TimerNotFound);

    let id = wheel
        .schedule(NEAR_DEADLINE, ZERO_PERIOD, TOKEN_A)
        .expect("scheduled timer");
    let before = snapshot(&wheel);
    assert_eq!(
        wheel.cancel(FORGED_POSITION).unwrap_err(),
        TimeError::InvalidTimerId
    );
    assert_eq!(
        wheel.cancel(id + ONE_TICK).unwrap_err(),
        TimeError::TimerNotFound
    );
    assert_eq!(snapshot(&wheel), before);
    assert_eq!(wheel.cancel(id), Ok(()));
    assert_eq!(wheel.timer_count(), 0);
    assert_eq!(wheel.cancel(id).unwrap_err(), TimeError::TimerNotFound);
    let fired = drive_to(&mut wheel, NEAR_DEADLINE + EXTRA_TICKS);
    assert_eq!(fired.len(), NO_FIRE);

    let moved = wheel
        .schedule(LEVEL_ONE_DEADLINE, ZERO_PERIOD, TOKEN_B)
        .expect("far timer for the move scenario");
    drive_to(&mut wheel, LEVEL_ONE_BASE + ONE_TICK);
    assert!(wheel.current_tick() > LEVEL_ONE_BASE);
    assert_eq!(wheel.cancel(moved), Ok(()));
    assert_eq!(wheel.timer_count(), 0);

    let replacement_deadline = wheel.current_tick() + NEAR_DEADLINE;
    let replacement = wheel
        .schedule(replacement_deadline, ZERO_PERIOD, TOKEN_C)
        .expect("slot reuse after expiry");
    assert_ne!(replacement, id);
    let fired = drive_to(&mut wheel, replacement_deadline + EXTRA_TICKS);
    assert_eq!(fired.len(), ONE_FIRE);
    assert_eq!(fired[0].1.timer_id(), replacement);
    assert_eq!(wheel.cancel(id).unwrap_err(), TimeError::TimerNotFound);
    assert_eq!(wheel.cancel(moved).unwrap_err(), TimeError::TimerNotFound);
    assert_eq!(wheel.timer_count(), 0);
}

#[test]
// CEP:ID: CS-c99
// CEP:WHAT: Pins capacity exhaustion exactness and transactionality: the SLOT_RING-th timer sharing a slot ring is accepted, the next is rejected with WheelFull byte-identically at both level zero and level one, and the undersized output buffer is rejected transactionally before the tick advances.
// CEP:WHY: design.md CIV-REQ-006 bounded state must fail closed exactly at the bound, and design.md CIV-REQ-004 requires every rejection to leave the wheel unchanged; the output-buffer precondition is the only other public tick failure and must be transactional too.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; same-slot level-zero timers share a deadline, level-one same-slot timers share a sixty-four-tick band.
// CEP:COST: offline test execution; two full snapshot comparisons.
// CEP:EVIDENCE: cargo test -p civ-time test_capacity_exhaustion_transactional.
fn test_capacity_exhaustion_transactional() {
    let mut wheel = build();
    let mut accepted = 0;
    while accepted < FULL_RING {
        let outcome = wheel.schedule(NEAR_DEADLINE, ZERO_PERIOD, TOKEN_A + accepted as u64);
        assert!(outcome.is_ok());
        accepted += 1;
    }
    let before = snapshot(&wheel);
    assert_eq!(
        wheel
            .schedule(NEAR_DEADLINE, ZERO_PERIOD, TOKEN_B)
            .unwrap_err(),
        TimeError::WheelFull
    );
    assert_eq!(snapshot(&wheel), before);
    assert_eq!(wheel.timer_count(), FULL_RING as u16);

    let mut wheel = build();
    let mut level_one_entries = 0;
    while level_one_entries < FULL_RING {
        let deadline = LEVEL_ONE_BASE + u64::from(level_one_entries as u16) + ONE_TICK;
        let outcome = wheel.schedule(deadline, ZERO_PERIOD, TOKEN_A);
        assert!(outcome.is_ok());
        level_one_entries += 1;
    }
    assert_eq!(wheel.level_count(SLICE_LEVEL_ONE), Ok(FULL_RING as u16));
    let before = snapshot(&wheel);
    let overflow_deadline = LEVEL_ONE_BASE + u64::from(FULL_RING as u16) + ONE_TICK;
    assert_eq!(
        wheel
            .schedule(overflow_deadline, ZERO_PERIOD, TOKEN_B)
            .unwrap_err(),
        TimeError::WheelFull
    );
    assert_eq!(snapshot(&wheel), before);

    let mut tiny = [FiredTimer::empty(); SLOT_RING - 1];
    let tick_before = wheel.current_tick();
    assert_eq!(
        wheel.on_tick(&mut tiny).unwrap_err(),
        TimeError::OutputTooSmall
    );
    assert_eq!(wheel.current_tick(), tick_before);
    let mut out = [FiredTimer::empty(); FIRE_CAPACITY];
    assert_eq!(wheel.on_tick(&mut out), Ok(NO_FIRE));
    assert_eq!(wheel.current_tick(), tick_before + ONE_TICK);
}

#[test]
// CEP:ID: CS-c100
// CEP:WHAT: Pins the monotonic order relations and wrap safety: equality, strict order and distance, the u64::MAX to zero boundary, the antipodal pair at exactly HALF_DOMAIN (the documented ambiguity), and the wrapping advance.
// CEP:WHY: design.md 16.1 time measurement depends on an order that stays correct across the 2^64 nanosecond wrap (about 584.5 years of uptime); the boundary, the antipode, and the wrap must all be pinned so no subsystem re-derives a broken comparison.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; HALF_DOMAIN is 2^63 nanoseconds.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-time test_monotonic_order_and_wrap_safety; Kani harness proof_monotonic_comparison_totality.
fn test_monotonic_order_and_wrap_safety() {
    let origin = MonotonicTime::from_nanos(ZERO_TOKEN);
    let early = MonotonicTime::from_nanos(FIVE_NANOS);
    let late = MonotonicTime::from_nanos(TEN_NANOS);
    assert!(!early.before(early));
    assert!(!early.after(early));
    assert_eq!(early.elapsed_since(early), ZERO_TOKEN);
    assert!(early.before(late));
    assert!(late.after(early));
    assert!(!late.before(early));
    assert!(!early.after(late));
    assert_eq!(late.elapsed_since(early), FIVE_NANOS);

    let maximum = MonotonicTime::from_nanos(u64::MAX);
    let wrapped = MonotonicTime::from_nanos(ONE_NANO);
    assert!(maximum.before(wrapped));
    assert!(wrapped.after(maximum));
    assert!(!wrapped.before(maximum));
    assert!(!maximum.after(wrapped));
    assert_eq!(wrapped.elapsed_since(maximum), TWO_NANOS);
    assert_eq!(late.elapsed_since(maximum), ELEVEN_NANOS);
    let mut counter = MonotonicTime::from_nanos(u64::MAX);
    counter.advance(TEN_NANOS);
    assert_eq!(counter.nanos(), NINE_NANOS);
    assert_eq!(counter.elapsed_since(maximum), TEN_NANOS);
    counter.advance(u64::MAX - TEN_NANOS);
    assert_eq!(counter.nanos(), u64::MAX - ONE_TICK);

    let antipode = MonotonicTime::from_nanos(HALF_DOMAIN);
    assert!(!origin.before(antipode));
    assert!(!origin.after(antipode));
    assert!(!antipode.before(origin));
    assert!(!antipode.after(origin));
    assert_eq!(antipode.elapsed_since(origin), HALF_DOMAIN);
    let beyond = MonotonicTime::from_nanos(TEN_NANOS + HALF_DOMAIN);
    assert!(!late.before(beyond));
    assert!(!beyond.before(late));
    assert!(!late.before(wrapped));
    assert_eq!(beyond.elapsed_since(late), HALF_DOMAIN);
}

#[test]
// CEP:ID: CS-c101
// CEP:WHAT: Pins the clock policy decisions: the zero-window construction rejection, the full sixteen-entry slice table with the out-of-range fail-closed arm, the storm window boundary semantics (inside, at, beyond, before the previous arrival, across a wrap), and the typed re-arm classification.
// CEP:WHY: design.md 3.4 integration (the timer-check slice per priority level) and the timer-spam guard are pure decisions the dispatcher shares with its tests; the exact table and boundary behavior must not drift (standards Law 8).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the storm window is measured in ticks.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-time test_clock_policy_decisions.
fn test_clock_policy_decisions() {
    assert_eq!(ClockPolicy::new(0).unwrap_err(), TimeError::InvalidArgument);
    let policy = ClockPolicy::new(STORM_WINDOW).expect("valid storm window");
    assert_eq!(policy.rearm_window(), STORM_WINDOW);
    assert_eq!(
        policy.deadline_slice_for_prio(SLICE_LEVEL_TOP),
        Ok(SLICE_BASE)
    );
    assert_eq!(
        policy.deadline_slice_for_prio(SLICE_LEVEL_ONE),
        Ok(SLICE_ONE)
    );
    assert_eq!(
        policy.deadline_slice_for_prio(SLICE_LEVEL_TWO),
        Ok(SLICE_TWO)
    );
    assert_eq!(
        policy.deadline_slice_for_prio(SLICE_LEVEL_THREE),
        Ok(SLICE_THREE)
    );
    assert_eq!(
        policy.deadline_slice_for_prio(SLICE_LEVEL_FLOOR),
        Ok(SLICE_MIN)
    );
    assert_eq!(
        policy.deadline_slice_for_prio(SLICE_LEVEL_FLOOR + ONE_TICK as u8),
        Ok(SLICE_MIN)
    );
    assert_eq!(
        policy.deadline_slice_for_prio(SLICE_BEYOND).unwrap_err(),
        TimeError::LevelOutOfRange
    );
    assert_eq!(
        policy.deadline_slice_for_prio(SLICE_FAR).unwrap_err(),
        TimeError::LevelOutOfRange
    );

    let previous = TEN_NANOS;
    assert!(policy.too_early(previous, previous));
    assert!(policy.too_early(previous, previous + STORM_GAP));
    assert!(!policy.too_early(previous, previous + STORM_EDGE));
    assert!(!policy.too_early(previous, previous + STORM_LATE));
    assert!(!policy.too_early(previous, previous - ONE_TICK));
    assert!(policy.too_early(STORM_WRAP_PREVIOUS, ZERO_TOKEN));
    assert_eq!(
        policy
            .classify_rearm(previous, previous + STORM_GAP)
            .unwrap_err(),
        TimeError::ReArmTooEarly
    );
    assert_eq!(
        policy.classify_rearm(previous, previous + STORM_EDGE),
        Ok(())
    );
    assert_eq!(policy.classify_rearm(previous, previous - ONE_TICK), Ok(()));
}
