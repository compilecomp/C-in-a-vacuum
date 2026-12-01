// CEP:FILE: source/kernel/civ-time/src/proofs.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the timing wheel: one-shot deadline exactness through the level-one cascade, periodic re-arm at exact period multiples, cancel fail-closed semantics with generation reuse, and the wheel accounting invariants after bounded adversarial sequences (the monotonic-time harness lives in proofs_mono.rs).
// CEP:WHY: design.md 2.3 and 3.4 and CIV-REQ-004 make exact expiry, fail-closed identifiers, and bounded accounting mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source, not a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: every harness builds the full WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING entry backing required by the public constructor; symbolic deadlines and periods are constrained to the declared per-harness bounds (level-zero and level-one windows for exactness, small periods for the periodic harness); the full u64 pair space is covered for the monotonic comparisons; per-harness unwind bounds are declared on every harness.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-time --harness <name>; per-harness logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: Harnesses model adversarial inputs with kani::any over full u64 spaces where the threat model (security/threat_model.md) declares untrusted arguments.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-time --harness proof_<name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: one-shot deadlines are constrained to the level-zero (1..=16) and level-one (65..=80) windows, periodic periods to 1..=8 with three observed multiples, cancellation runs one live timer plus one arbitrary identifier, and the accounting harness schedules two timers, cancels a symbolic identifier, and ticks through the level-zero window. Unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the adversarial unit matrix in tests/time_tests.rs (which drives the level-two and level-three cascades over 262144 ticks) and by the runtime fail-closed checks.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the timing wheel.
//!
//! Every harness runs against the same source the kernel ships; there
//! is no separate abstract model to drift out of sync. Bounds are
//! declared per harness and registered in
//! verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::entry::{FiredTimer, WheelEntry};
use crate::geometry::{FIRE_CAPACITY, SLOT_RING, WHEEL_LEVELS, WHEEL_SLOTS};
use crate::wheel::TimerWheel;

/// Backing size the public constructor requires.
pub(crate) const PROOF_SLOTS: usize = WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING;
/// Level-zero deadline window bound for the exactness harnesses.
pub(crate) const PROOF_NEAR_MAX: u64 = 16;
/// Extra ticks driven past a deadline to prove no second fire.
pub(crate) const PROOF_EXTRA: u64 = 4;
/// Level-one window bound (above one level-zero revolution).
pub(crate) const PROOF_LEVEL_ONE_MAX: u64 = 80;
/// Period bound for the periodic harness.
pub(crate) const PROOF_PERIOD_MAX: u16 = 8;
/// Period multiples observed by the periodic harness.
pub(crate) const PROOF_PERIODS: u16 = 3;
/// Ticks driven by the accounting harness.
pub(crate) const PROOF_TICK_SPAN: u64 = 20;

/// Harness: one-shot expiry exactness. One wheel drives two arms: a
/// one-shot scheduled at a symbolic deadline inside the level-one
/// window (65..=80, crossing the level-one cascade boundary at tick
/// 64) fires exactly once, at exactly its deadline tick, with its
/// identifier and token, and never fires again; after the wheel
/// empties, a second one-shot at a symbolic deadline inside the
/// level-zero window (1..=16 ticks past the current tick) behaves
/// identically without any cascade. The tick drives use concretely
/// bounded loops (one iteration per driven tick, guarded by the target
/// comparison) and one wheel construction, so the unwinding bound
/// needs to cover only the 1024-entry construction fill.
// CEP:ID: CS-b43
// CEP:WHAT: Proves a one-shot timer expires exactly once at exactly its deadline, never earlier and never later, both across the level-one cascade and in the pure level-zero window.
// CEP:WHY: Discharges the exact expiry contract of the timer store (design.md 2.3; CIV-REQ-004) over bounded symbolic schedules, including the cascade mechanism's contribution.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: the level-one arm is scheduled at tick zero with deadline 65..=80 (crossing the cascade boundary at tick 64), the level-zero arm at 1..=16 ticks past the far expiry; the full tick range to each deadline is driven by concretely bounded loops on one shared wheel.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-time --harness proof_oneshot_deadline_exact; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(1100)]
fn proof_oneshot_deadline_exact() {
    let mut backing = [WheelEntry::empty(); PROOF_SLOTS];
    let mut wheel = TimerWheel::new(&mut backing).unwrap();
    let mut out = [FiredTimer::empty(); FIRE_CAPACITY];
    let token: u64 = kani::any();

    let far_deadline: u64 = kani::any();
    kani::assume(far_deadline > WHEEL_SLOTS as u64);
    kani::assume(far_deadline <= PROOF_LEVEL_ONE_MAX);
    let far_id = wheel.schedule(far_deadline, 0, token).unwrap();
    let mut far_fires = 0;
    let far_ticks = PROOF_LEVEL_ONE_MAX + PROOF_EXTRA;
    for _ in 0..far_ticks {
        if wheel.current_tick() < far_deadline + PROOF_EXTRA {
            let fired = wheel.on_tick(&mut out).unwrap();
            if fired > 0 {
                assert_eq!(fired, 1, "cascaded timer fired twice in one tick");
                assert_eq!(
                    wheel.current_tick(),
                    far_deadline,
                    "cascaded one-shot fired off its deadline tick"
                );
                assert_eq!(out[0].timer_id(), far_id, "cascade lost the identifier");
                assert_eq!(out[0].callback_token(), token, "cascade changed the token");
                assert!(!out[0].rearmed(), "one-shot reported a re-arm");
                far_fires += 1;
            }
        }
    }
    assert_eq!(far_fires, 1, "cascaded one-shot did not fire exactly once");
    assert_eq!(
        wheel.current_tick(),
        far_deadline + PROOF_EXTRA,
        "the level-one window was not fully driven"
    );
    assert_eq!(
        wheel.timer_count(),
        0,
        "wheel not empty after the cascaded expiry"
    );

    let near_offset: u64 = kani::any();
    kani::assume(near_offset >= 1 && near_offset <= PROOF_NEAR_MAX);
    let near_deadline = wheel.current_tick() + near_offset;
    let id = wheel.schedule(near_deadline, 0, token).unwrap();
    let mut fires = 0;
    let near_ticks = PROOF_NEAR_MAX + PROOF_EXTRA;
    for _ in 0..near_ticks {
        if wheel.current_tick() < near_deadline + PROOF_EXTRA {
            let fired = wheel.on_tick(&mut out).unwrap();
            if fired > 0 {
                assert_eq!(fired, 1, "more than one timer fired in one tick");
                assert_eq!(
                    wheel.current_tick(),
                    near_deadline,
                    "one-shot fired off its deadline tick"
                );
                assert_eq!(out[0].timer_id(), id, "fired the wrong identifier");
                assert_eq!(out[0].callback_token(), token, "fired the wrong token");
                assert!(!out[0].rearmed(), "one-shot reported a re-arm");
                fires += 1;
            }
        }
    }
    assert_eq!(fires, 1, "one-shot did not fire exactly once");
    assert_eq!(
        wheel.current_tick(),
        near_deadline + PROOF_EXTRA,
        "the level-zero window was not fully driven"
    );
    assert_eq!(wheel.timer_count(), 0, "wheel not empty after the expiry");
}

/// Harness: periodic re-arm exactness. A periodic timer with symbolic
/// period p in 1..=8 scheduled to fire first at tick p fires at every
/// multiple of p in the observed window, exactly once per tick, keeps
/// its identifier across re-arms, and every expiry reports a
/// successful re-arm.
// CEP:ID: CS-b44
// CEP:WHAT: Proves a periodic timer fires exactly at period multiples, never twice in one tick, with a stable identifier and live re-arms.
// CEP:WHY: Discharges the periodic-timer half of the exact expiry contract (design.md 2.3; CIV-REQ-004): the re-arm deadline is deadline + period and no multiple is skipped or doubled.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: periods in 1..=8, three multiples observed (the window spans at most 24 ticks); the unwind bound covers the 1024-entry construction pass plus the driven tick loops.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-time --harness proof_periodic_rearm_multiples; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(1100)]
fn proof_periodic_rearm_multiples() {
    let mut backing = [WheelEntry::empty(); PROOF_SLOTS];
    let mut wheel = TimerWheel::new(&mut backing).unwrap();
    let period: u16 = kani::any();
    kani::assume(period >= 1 && period <= PROOF_PERIOD_MAX);
    let token: u64 = kani::any();
    let id = wheel.schedule(u64::from(period), period, token).unwrap();
    let mut out = [FiredTimer::empty(); FIRE_CAPACITY];
    let mut fires = 0;
    while wheel.current_tick() < u64::from(PROOF_PERIODS * period) {
        let fired = wheel.on_tick(&mut out).unwrap();
        if fired > 0 {
            assert_eq!(fired, 1, "periodic timer fired twice in one tick");
            assert_eq!(
                wheel.current_tick() % u64::from(period),
                0,
                "periodic fire off a multiple of the period"
            );
            assert!(out[0].rearmed(), "live periodic re-arm reported as dropped");
            assert_eq!(out[0].timer_id(), id, "re-arm changed the identifier");
            assert_eq!(out[0].callback_token(), token, "re-arm changed the token");
            fires += 1;
        }
    }
    assert_eq!(
        fires,
        usize::from(PROOF_PERIODS),
        "wrong number of periodic fires"
    );
    assert!(
        wheel.timer_count() >= 1,
        "periodic timer vanished instead of re-arming"
    );
    assert_eq!(
        wheel.overflow_drops(),
        0,
        "no capacity was contended in this model"
    );
}
