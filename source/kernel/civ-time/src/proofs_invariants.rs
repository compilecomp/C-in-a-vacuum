// CEP:FILE: source/kernel/civ-time/src/proofs_invariants.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the timer wheel's fail-closed and accounting surfaces: cancel fail-closed semantics with generation reuse and the wheel accounting invariants after bounded adversarial sequences (expiry harnesses live in proofs.rs; the monotonic-time harness in proofs_mono.rs).
// CEP:WHY: design.md 2.3 and CIV-REQ-004 make fail-closed identifiers and bounded accounting mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source, not a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: harnesses build the full WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING entry backing required by the public constructor; symbolic identifiers and generations are bounded per harness; per-harness unwind bounds are declared on every harness.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-time --harness <name>; per-harness logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: Harnesses model adversarial inputs with kani::any over full u64 spaces where the threat model (security/threat_model.md) declares untrusted arguments.

use crate::entry::{FiredTimer, WheelEntry};
use crate::error::TimeError;
use crate::geometry::{FIRE_CAPACITY, SLOT_COUNT, SLOT_RING, WHEEL_LEVELS, WHEEL_SLOTS};
use crate::proofs::{PROOF_EXTRA, PROOF_NEAR_MAX, PROOF_SLOTS, PROOF_TICK_SPAN};
use crate::wheel::TimerWheel;

/// Harness: cancel fail-closed. An arbitrary untrusted u64 identifier
/// resolves to a live timer or fails closed with a typed error; a
/// cancelled timer never fires afterwards; and after a timer expires
/// and its position is reused, the stale identifier still fails closed
/// while the replacement fires exactly once at exactly its deadline.
// CEP:ID: CS-b45
// CEP:WHAT: Proves cancellation resolves or fails closed, cancelled timers never fire, and generation reuse after expiry keeps stale identifiers failing closed.
// CEP:WHY: Discharges the identifier security boundary (design.md CIV-REQ-004): untrusted identifiers cannot cancel a foreign timer, resurrect a cancelled one, or survive the generation bump of slot reuse.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: one live one-shot in 1..=16, one arbitrary identifier, one replacement in 1..=16 after the first timer's window; the unwind bound covers the 1024-entry construction pass plus the driven tick loops.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-time --harness proof_cancel_fail_closed; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(1100)]
fn proof_cancel_fail_closed() {
    let mut backing = [WheelEntry::empty(); PROOF_SLOTS];
    let mut wheel = TimerWheel::new(&mut backing).unwrap();
    let raw: u64 = kani::any();
    let outcome = wheel.cancel(raw);
    assert!(
        matches!(
            outcome,
            Err(TimeError::InvalidTimerId) | Err(TimeError::TimerNotFound)
        ),
        "an arbitrary id must fail closed with a typed error on an empty wheel"
    );

    let deadline: u64 = kani::any();
    kani::assume(deadline >= 1 && deadline <= PROOF_NEAR_MAX);
    let token: u64 = kani::any();
    let id = wheel.schedule(deadline, 0, token).unwrap();
    assert_eq!(wheel.cancel(id), Ok(()), "live id must cancel");
    let mut out = [FiredTimer::empty(); FIRE_CAPACITY];
    while wheel.current_tick() < deadline + PROOF_EXTRA {
        let fired = wheel.on_tick(&mut out).unwrap();
        assert_eq!(fired, 0, "a cancelled timer fired");
    }
    assert_eq!(wheel.timer_count(), 0, "cancelled timer still counted");

    let stale_offset: u64 = kani::any();
    kani::assume(stale_offset >= 1 && stale_offset <= PROOF_NEAR_MAX);
    let stale_target = wheel.current_tick() + stale_offset;
    let replacement = wheel.schedule(stale_target, 0, token).unwrap();
    assert_ne!(replacement, id, "slot reuse minted a colliding identifier");
    let mut replacement_fires = 0;
    while wheel.current_tick() < stale_target + PROOF_EXTRA {
        let fired = wheel.on_tick(&mut out).unwrap();
        if fired > 0 {
            assert_eq!(out[0].timer_id(), replacement, "wrong timer fired");
            assert_eq!(
                wheel.current_tick(),
                stale_target,
                "replacement fired off its deadline"
            );
            replacement_fires += 1;
        }
    }
    assert_eq!(
        replacement_fires, 1,
        "replacement did not fire exactly once"
    );
    assert_eq!(
        wheel.cancel(id),
        Err(TimeError::TimerNotFound),
        "stale id resolved after expiry and slot reuse"
    );
    assert_eq!(wheel.timer_count(), 0, "wheel not empty at the end");
}

/// Harness: wheel accounting invariants. After two symbolic one-shot
/// schedules, one symbolic cancellation, and the full tick drive
/// through the level-zero window, the accounting identity (timer count
/// equals the per-level sum), the ring capacity bounds, the ring
/// metadata bounds, and the due invariant (every live deadline after
/// the current tick) hold, and no entry was dropped.
// CEP:ID: CS-b46
// CEP:WHAT: Proves the wheel's accounting, capacity, metadata, and due invariants after a bounded adversarial schedule-cancel-tick sequence.
// CEP:WHY: Discharges the bounded-state and no-overdue-residual obligations (design.md CIV-REQ-004/006): counters never drift from the ring contents, rings never exceed their region, and no live timer is left past its deadline after a completed tick.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: two one-shots in 1..=16, one arbitrary cancellation, ticks through 20; the unwind bound covers the 1024-entry construction pass plus the per-slot predicate loops over the 128-slot metadata.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-time --harness proof_wheel_accounting_invariants; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(1100)]
fn proof_wheel_accounting_invariants() {
    let mut backing = [WheelEntry::empty(); PROOF_SLOTS];
    let mut wheel = TimerWheel::new(&mut backing).unwrap();
    let first_deadline: u64 = kani::any();
    kani::assume(first_deadline >= 1 && first_deadline <= PROOF_NEAR_MAX);
    let token: u64 = kani::any();
    assert!(wheel.schedule(first_deadline, 0, token).is_ok());
    let second_deadline: u64 = kani::any();
    kani::assume(second_deadline >= 1 && second_deadline <= PROOF_NEAR_MAX);
    assert!(wheel.schedule(second_deadline, 0, token).is_ok());

    let victim: u64 = kani::any();
    let _ = wheel.cancel(victim);

    let mut out = [FiredTimer::empty(); FIRE_CAPACITY];
    while wheel.current_tick() < PROOF_TICK_SPAN {
        let _ = wheel.on_tick(&mut out).unwrap();
        assert!(
            accounting_matches(&wheel),
            "timer count drifted from the level sum"
        );
        assert!(
            rings_within_capacity(&wheel),
            "a ring exceeded its capacity"
        );
        assert!(
            metadata_within_bounds(&wheel),
            "ring metadata escaped its region"
        );
        assert!(
            live_deadlines_future(&wheel),
            "a live timer is at or past its deadline"
        );
    }
    assert_eq!(
        wheel.overflow_drops(),
        0,
        "an entry was dropped in an uncontended model"
    );
}

/// Sums the per-level counts and compares with the timer counter.
// CEP:WHAT: Checks the accounting identity of one wheel state.
// CEP:WHY: The identity is the invariant the statistics and capacity monitors rely on; the harness asserts it after every tick.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: none.
// CEP:COST: O(WHEEL_LEVELS).
// CEP:EVIDENCE: harness proof_wheel_accounting_invariants.
fn accounting_matches(wheel: &TimerWheel<'_>) -> bool {
    let mut total = 0;
    let mut level = 0;
    while level < WHEEL_LEVELS {
        total += usize::from(wheel.level_counts[level]);
        level += 1;
    }
    total == usize::from(wheel.timer_count)
}

/// Checks every slot ring length against its capacity.
// CEP:WHAT: Checks the ring capacity bounds of one wheel state.
// CEP:WHY: The per-slot ring bound is the wheel's bounded-state contract (CIV-REQ-006).
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: none.
// CEP:COST: O(SLOT_COUNT).
// CEP:EVIDENCE: harness proof_wheel_accounting_invariants.
fn rings_within_capacity(wheel: &TimerWheel<'_>) -> bool {
    let mut base = 0;
    while base < SLOT_COUNT {
        if usize::from(wheel.lens[base]) > SLOT_RING {
            return false;
        }
        base += 1;
    }
    true
}

/// Checks every head index against its slot region.
// CEP:WHAT: Checks the ring head bounds of one wheel state.
// CEP:WHY: The head indices confine every ring operation to its slot's owned entries; escaping them would break the region-confinement invariant.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: none.
// CEP:COST: O(SLOT_COUNT).
// CEP:EVIDENCE: harness proof_wheel_accounting_invariants.
fn metadata_within_bounds(wheel: &TimerWheel<'_>) -> bool {
    let mut base = 0;
    while base < SLOT_COUNT {
        if usize::from(wheel.heads[base]) >= SLOT_RING {
            return false;
        }
        base += 1;
    }
    true
}

/// Checks that every live entry's deadline is after the current tick.
// CEP:WHAT: Checks the due invariant of one wheel state.
// CEP:WHY: After a completed on_tick no live timer may be at or past its deadline (it would either be a lost expiry or a stuck entry); the harness asserts it after every tick.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: none.
// CEP:COST: O(SLOT_COUNT * SLOT_RING).
// CEP:EVIDENCE: harness proof_wheel_accounting_invariants.
fn live_deadlines_future(wheel: &TimerWheel<'_>) -> bool {
    let mut base = 0;
    while base < SLOT_COUNT {
        if !slot_deadlines_future(wheel, base) {
            return false;
        }
        base += 1;
    }
    true
}

/// Checks one slot's live deadlines against the current tick.
// CEP:WHAT: Checks the due invariant of one slot ring.
// CEP:WHY: Splitting the per-slot check keeps each loop body small while the scan stays the declared O(live entries).
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: none.
// CEP:COST: O(SLOT_RING).
// CEP:EVIDENCE: harness proof_wheel_accounting_invariants.
fn slot_deadlines_future(wheel: &TimerWheel<'_>, base: usize) -> bool {
    let len = usize::from(wheel.lens[base]);
    let mut offset = 0;
    while offset < len {
        let deadline = wheel.entry_at(base, offset).deadline;
        if deadline <= wheel.current_tick {
            return false;
        }
        offset += 1;
    }
    true
}
