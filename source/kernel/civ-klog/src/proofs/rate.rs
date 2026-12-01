// CEP:FILE: source/kernel/civ-klog/src/proofs/rate.rs
// CEP:WHAT: The rate limiter Kani harness: the drop verdict occurs only when the tracked window count is exactly at the limit (the bound performs enough in-window allows on one key to reach the limit, so the drop arm is reachable and the claim is not vacuous), allow transitions are exact (new window or count plus one), drops are transactional, and untracked keys become tracked on allow.
// CEP:WHY: Discharges the bounded-flooding obligation of design.md 3.1 logging mechanically (the limiter's verdict must be a total, exact function of its state); split into its own file to hold the FV-1 atomic-file bound (standards 62.5) with the bound statement attached to the harness it describes.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (FV-REFINEMENT below and verification/proof-registry.json); non-decreasing ticks against the tracked window start (the fail-closed regression arm is covered by test CS-c106 and the table-exhaustion arm by CS-c107).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-klog --harness proof_rate_limit_drop_only_at_limit; log in verification/evidence/kani/proof_rate_limit_drop_only_at_limit.log.
// CEP:SECURITY: Symbolic window ticks over the full u64 range model the caller-controlled time input the threat perimeter declares.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-klog --harness proof_rate_limit_drop_only_at_limit
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Exercises the exact kernel limiter (no abstract model). Bounded: 9 nondeterministic permit decisions on one fixed key (one more than RATE_LIMIT_PER_WINDOW = 8, so a single window can fill to the limit and the DropByRateLimit arm is reachable rather than vacuous) with symbolic u64 window ticks assumed non-decreasing against the tracked window start; tick regression and table exhaustion are out of model (covered by tests CS-c106 and CS-c107).
// CEP:FV-AXIOMS: none
//! Rate-limiter harness for the kernel logging crate.

use crate::rate::{
    RateLimiter, RateVerdict, FIRST_WINDOW_COUNT, RATE_LIMIT_PER_WINDOW, RATE_TABLE_SLOTS,
    RATE_WINDOW_TICKS,
};
use crate::record::{LogFacility, MSG_RATE_LIMIT_DROP};

/// Number of nondeterministic rate-limit decisions: RATE_LIMIT_PER_WINDOW
/// in-window allows on one key plus one, so the tracked count can reach the
/// limit and the drop arm is exercised (a smaller bound would leave the
/// drop verdict unreachable and the drop-at-limit property vacuous).
const PROOF_RATE_OPS: usize = 9;

/// Harness: the rate limiter's exactness and transactionality over
/// bounded nondeterministic decisions on one key with non-decreasing
/// ticks: a drop verdict happens only when the window count is exactly
/// at the limit (never below it), an allow either opens a new window
/// (count 1, window start at the tick) or increments the count by
/// exactly one inside the window, a drop mutates only the saturating
/// drop counter, and an untracked key becomes tracked on allow.
///
/// Model bound: 9 decisions (the limit plus one, so the drop arm is
/// reachable), one fixed key, ticks assumed non-decreasing
/// against the tracked window start (the regression arm is covered by
/// test CS-c106; the table-exhaustion arm is covered by test CS-c107).
// CEP:ID: CS-b49
// CEP:WHAT: Proves the drop verdict occurs only at the window limit and never below it, allow transitions are exact (new window or count+1), drops are transactional (window accounting unchanged, drop counter +1), and new keys are tracked on allow.
// CEP:WHY: Discharges the bounded-flooding obligation of design.md 3.1 logging: the limiter's verdict must be a total, exact function of its state, or a hot message id could either escape the limit or lose evidence invisibly.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); non-decreasing ticks (the fail-closed regression arm is covered by test CS-c106).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-klog --harness proof_rate_limit_drop_only_at_limit; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(16)]
fn proof_rate_limit_drop_only_at_limit() {
    let mut limiter = RateLimiter::new();
    let facility = LogFacility::Kernel;
    let message_id = MSG_RATE_LIMIT_DROP;
    let mut step = 0;
    while step < PROOF_RATE_OPS {
        let mut slot_index = RATE_TABLE_SLOTS;
        let mut scan = 0;
        while scan < RATE_TABLE_SLOTS {
            if limiter.slots[scan].matches(facility, message_id) {
                slot_index = scan;
            }
            scan += 1;
        }
        let tracked = slot_index < RATE_TABLE_SLOTS;
        let before = if tracked {
            Some((
                limiter.slots[slot_index].window_start,
                limiter.slots[slot_index].count,
            ))
        } else {
            None
        };
        let tick: u64 = kani::any();
        if let Some((window_start, _)) = before {
            kani::assume(tick >= window_start);
        }
        let dropped_before = limiter.dropped;
        let verdict = limiter.permit(facility, message_id, tick);
        match verdict {
            Ok(RateVerdict::Allow) => {
                assert_eq!(limiter.dropped, dropped_before, "allow must not drop-count");
                match before {
                    Some((window_start, count)) => {
                        let slot = limiter.slots[slot_index];
                        let window_end = window_start.saturating_add(RATE_WINDOW_TICKS);
                        if tick >= window_end {
                            assert_eq!(slot.window_start, tick, "a new window opens at the tick");
                            assert_eq!(
                                slot.count, FIRST_WINDOW_COUNT,
                                "a new window starts at one"
                            );
                        } else {
                            assert_eq!(slot.window_start, window_start, "the window is stable");
                            assert_eq!(slot.count, count + 1, "the count increments by one");
                            assert!(slot.count <= RATE_LIMIT_PER_WINDOW, "the count bound");
                        }
                    }
                    None => {
                        let mut tracked_now = false;
                        let mut confirm = 0;
                        while confirm < RATE_TABLE_SLOTS {
                            if limiter.slots[confirm].matches(facility, message_id) {
                                tracked_now = true;
                            }
                            confirm += 1;
                        }
                        assert!(tracked_now, "an allowed new key must become tracked");
                    }
                }
            }
            Ok(RateVerdict::DropByRateLimit) => match before {
                Some((window_start, count)) => {
                    assert_eq!(
                        count, RATE_LIMIT_PER_WINDOW,
                        "a drop verdict only occurs at the limit"
                    );
                    assert_eq!(
                        limiter.slots[slot_index].window_start, window_start,
                        "a drop must not move the window"
                    );
                    assert_eq!(
                        limiter.slots[slot_index].count, count,
                        "a drop must not change the count"
                    );
                    assert_eq!(
                        limiter.dropped,
                        dropped_before + 1,
                        "the drop counter is exact"
                    );
                }
                None => assert!(false, "a drop requires a tracked key"),
            },
            Err(err) => assert!(false, "no error is reachable within the bound: {err:?}"),
        }
        step += 1;
    }
}
