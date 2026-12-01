// CEP:FILE: source/kernel/civ-time/src/lib.rs
// CEP:WHAT: Crate root for the CIV timer and monotonic-time model (design.md 2.3 timer initialization, 3.4 scheduler tick source, 16.1 time measurement): module wiring for the monotonic clock, the hierarchical timing wheel, the clock policy, the error taxonomy, and the Kani harnesses.
// CEP:WHY: Wires the clock model, the timer store, and the scheduler-facing policy behind one no_std surface so the kernel dispatcher depends on a single proof-backed unit with typed failures, and records the hardware-clock boundary (design.md 2.3, 16.1) at the crate boundary (ticket CEP-116 scope).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-116
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: One wheel instance per backing store at a time, enforced by the borrow checker through the &mut [WheelEntry] backing store; tick deltas and deadlines arrive as arguments (the crate holds no hardware clock, no tick source, and no timer callback code); timer identifiers are opaque u64 values.
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-time; cargo kani -p civ-time (per-harness logs in verification/evidence/kani/); entries in verification/proof-registry.json.
// CEP:SECURITY: The subsystem is the kernel's timer and tick authority model (design.md 2.3, 3.4; CIV-REQ-004/005); every API treats deadlines, tick counts, and timer identifiers as untrusted and fails closed.
//! CIV timers and monotonic time (design.md 2.3, 3.4, 16.1).
//!
//! A hardware-free model of the kernel's time subsystem. It has three
//! parts: a wraparound-safe monotonic clock (`MonotonicTime`), a
//! hierarchical timing wheel over caller-provided backing
//! (`TimerWheel`), and the scheduler-facing clock decisions
//! (`ClockPolicy`). The caller supplies every tick delta; the real
//! TSC/HPET/LAPIC-timer drivers that produce those deltas are a
//! documented integration point, not code in this crate (ticket
//! CEP-116).
//!
//! # Monotonic domain and wrap safety
//!
//! `MonotonicTime` is a u64 nanosecond counter, so its domain is 2^64
//! nanoseconds, about 584.5 years. The counter is a point on the circle
//! Z/2^64, and the order methods classify pairs by modular distance:
//! `a.before(b)` holds exactly when the forward distance
//! `b - a (mod 2^64)` is nonzero and below 2^63 nanoseconds (about
//! 292.3 years). Any pair separated by less than half the domain is
//! classified consistently no matter where the counter sits relative
//! to the wrap, which is the wrap-safety argument: a clock that has
//! wrapped continues to order all realistic kernel intervals (the
//! longest ones are seconds, nine orders of magnitude below the
//! ambiguity point). Exactly one pair class is ambiguous: two stamps
//! separated by exactly 2^63 nanoseconds, where neither direction is
//! shorter and both `before` and `after` return false; the
//! documentation of `MonotonicTime::before` declares this residual
//! instead of hiding it. `elapsed_since` returns the modular forward
//! distance, exact below 2^63 nanoseconds and wrapping above it, and
//! `advance` wraps at 2^64 by documented design so the model never
//! fails at the counter boundary.
//!
//! # Wheel geometry and the exact expiry contract
//!
//! The wheel is `WHEEL_LEVELS` levels of `WHEEL_SLOTS` slots, each
//! slot a bounded FIFO ring of `SLOT_RING` timer entries. Slot
//! resolution: a level-`L` slot covers `WHEEL_SLOTS^L` ticks (level 0
//! one tick, level 1 sixty-four, level 2 4096, level 3 262144), a
//! level-`L` ring spans `WHEEL_SLOTS^(L+1)` ticks, and the whole
//! wheel's lookahead horizon is `WHEEL_SLOTS^WHEEL_LEVELS = 64^4 =
//! 2^24` ticks (deadlines at or beyond the horizon fail closed with
//! `TimeError::DeadlineBeyondHorizon`). A timer with deadline `D` and
//! `r = D - current` remaining is placed at the smallest level `L`
//! with `r < WHEEL_SLOTS^(L+1)` in slot `(D >> (6 * L)) & 63`.
//!
//! Expiry is exact. `on_tick` advances the tick, cascades every level
//! whose boundary the new tick crosses (coarsest level first), then
//! drains the level-zero slot the tick visits. The cascade of the slot
//! containing `D` at level `L` happens exactly at tick
//! `floor(D / WHEEL_SLOTS^L) * WHEEL_SLOTS^L` and moves the timer
//! strictly down one level; by induction the timer reaches the visited
//! level-zero slot no later than tick `D`, and the drain fires only
//! entries whose deadline is at or before the current tick, so a
//! one-shot fires exactly once at exactly its deadline tick and a
//! periodic timer with period `p` fires at every `D + k * p`, never
//! twice in one tick. The Kani harnesses (in `src/proofs.rs`,
//! `src/proofs_invariants.rs`, and `src/proofs_mono.rs`) check these
//! properties over bounded symbolic schedules; the recorded run
//! status of each harness (verified, or resource-limited and not
//! claimed) is per entry in verification/proof-registry.json.
//!
//! Cost: schedule is O(1) (at most `WHEEL_LEVELS` placement steps plus
//! one ring write); one `on_tick` is O(1) amortized with a worst case
//! of `WHEEL_LEVELS * SLOT_RING` entry moves at a tick that crosses
//! every level boundary (20 moves at the shipped constants) plus at
//! most `SLOT_RING` expiries; `cancel` and `next_deadline` are
//! O(`WHEEL_LEVELS * WHEEL_SLOTS * SLOT_RING`) scans, costs disclosed
//! in their item documentation with tickets CEP-117 and CEP-118.
//!
//! # Timer identifiers
//!
//! `schedule` returns a u64 identifier packing the flat backing
//! position it was minted at above bit 16 and the position's live u16
//! generation below it (the civ-proc pattern). Entries carry their
//! identifier with them through cascades and periodic re-arms, and
//! `cancel` resolves identifiers by scanning live entries, so an
//! identifier stays valid while its timer lives anywhere in the wheel
//! and fails closed (`TimeError::TimerNotFound`) after expiry or
//! cancellation. Every vacancy of a position advances that position's
//! generation, so a slot freed by expiry is reusable while every
//! outstanding identifier for the vacated timer fails closed. The u16
//! generation width leaves one documented residual: a position vacated
//! 65536 times can re-mint an identifier still held live by a timer
//! that survived all 65536 removals from its home position; no kernel
//! workload approaches this churn and the collision is recorded here,
//! not silently assumed.
//!
//! # Failure policy
//!
//! Every fallible operation returns a typed `TimeError`. Rejections at
//! the public boundary (stale deadline, beyond-horizon deadline, full
//! target ring, undersized expiry output, forged or stale identifier,
//! out-of-range level, exhausted tick counter) are transactional: the
//! wheel state is byte-identical after the error. One failure class is
//! deliberately not transactional: an internal placement during a tick
//! (cascade or periodic re-arm) that finds its target ring full cannot
//! be rolled back mid-tick, so the affected entry is dropped, the
//! wheel's `overflow_drops` counter advances (fail-loud, pollable),
//! and a periodic timer whose re-arm was dropped reports
//! `rearmed == false` in its expiry record. Ticket CEP-117 tracks
//! removing the drop path with a spill area.
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 2.3/3.4/16.1 surfaces: the timer store
//! (schedule, cancel, periodic re-arm, exact expiry), the tick source
//! consumer (`on_tick` advancing one caller-supplied tick), deadline
//! accounting (`next_deadline`, timer and per-level counts, the
//! dropped-entry statistic), monotonic time measurement
//! (wraparound-safe order and distance), and the scheduler policy
//! integration (timer-check slice per priority, re-arm storm guard).
//! UNDEFINED at this increment, declared here rather than silently
//! assumed: the hardware clock drivers (TSC calibration, HPET, LAPIC
//! timer programming, design.md 2.3 and 16.1; ticket CEP-116), the
//! nanosecond-to-tick mapping policy, multi-CPU wheel instances and
//! their locking (design.md 3.5), timer priorities and classes beyond
//! the single wheel, expiry callback dispatch beyond the opaque token,
//! and the deadline-heap optimization for `next_deadline` (ticket
//! CEP-118).
//!
//! # Integration points
//!
//! Depends on: nothing at this increment. Declared future dependency:
//! the hardware clock drivers of ticket CEP-116, which will call
//! `on_tick` once per timer interrupt and feed `MonotonicTime`
//! deltas. Depended on by: the scheduler (design.md 3.4; civ-sched's
//! `on_tick` decision consumes the ticks this wheel produces, and
//! `ClockPolicy::deadline_slice_for_prio` sizes the quantum between
//! wheel checks), and every kernel timeout path (sleep, leases,
//! watchdogs) through the schedule/cancel/expiry surface.
//!
//! # Concurrency
//!
//! A `TimerWheel` is single-owner (the CPU that owns the timer
//! interrupt) and not Sync or Send beyond the backing store's
//! autotraits; cross-CPU timer access requires the design.md 3.5
//! synchronization increment to define the locking and
//! memory-ordering contract. Each public method's effect is atomic
//! with its call: no intermediate observable states, and failures
//! mutate nothing (the mid-tick drop class above is the documented
//! exception, and it is atomic in the sense that the tick either
//! completes with a countable drop or fails before mutating).
#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod entry;
pub mod error;
pub mod geometry;
pub mod mono;
pub mod policy;
pub mod wheel;

#[cfg(kani)]
mod proofs;

#[cfg(kani)]
mod proofs_invariants;

#[cfg(kani)]
mod proofs_mono;

pub use entry::{FiredTimer, WheelEntry};
pub use error::TimeError;
pub use geometry::{FIRE_CAPACITY, SLOT_RING, TICK_HORIZON, WHEEL_LEVELS, WHEEL_SLOTS};
pub use mono::MonotonicTime;
pub use policy::ClockPolicy;
pub use wheel::TimerWheel;
