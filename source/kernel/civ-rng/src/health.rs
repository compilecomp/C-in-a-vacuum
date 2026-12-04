// CEP:FILE: source/kernel/civ-rng/src/health.rs
// CEP:WHAT: The entropy source health tests: a repetition-count test and a tumbling-window adaptive-proportion test over caller-maintained state, each returning a Healthy or Unhealthy verdict with a per-test reason code.
// CEP:WHY: design.md 9.4 entropy collector/estimator and 1.1.26 require source health monitoring before entropy is trusted; a stuck or heavily biased source must be classified Unhealthy with a nameable reason so the seeding policy (RngPolicy) fails closed, rather than the failure surfacing as silently weak salts.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-108
// CEP:FAILURE: observe is total: any u64 sample produces a verdict, never a panic; the tests keep no secrets and allocate nothing.
// CEP:ASSUMES: The engineering basis is the repetition-count and adaptive-proportion test families of NIST SP 800-90B sections 4.4.1 and 4.4.2; the cutoff and window constants are named and derivable, but this is a model implementation, not a certified 800-90B conformance build (Known Limitation, the residual recorded in the closed CEP-108 ledger row; the 6.3.1 estimator itself has landed as the audited port in estimate.rs). Verdicts are per-observation predicates on the maintained state; stickiness across observations is the caller's policy decision (the continuous-testing policy is the kernel wiring scope, ticket CEP-109).
// CEP:COST: observe is O(1) in both tests; state is three words (repetition) or four words (proportion); no allocation.
// CEP:EVIDENCE: unit tests in source/kernel/civ-rng/tests/rng_tests.rs; Kani harnesses proof_repetition_count_verdict_total, proof_adaptive_proportion_verdict_total; entries in verification/proof-registry.json.
// CEP:SECURITY: Samples are untrusted u64 values (threat model TM-2); the state machines are total over the full u64 sample space, so a malicious source cannot panic the monitor, and verdicts leak only the classification the caller already requested.

//! Health tests for an entropy source.

/// Repetition-count cutoff: a run of this many consecutive identical samples
/// is declared Unhealthy.
///
/// Derivation basis (documented, not certified): under a full-entropy u64
/// source, a repeat has probability 2^-64, far below the 2^-20 significance
/// target of the 800-90B repetition-count family, so the family's cutoff
/// formula collapses to C = 2 for 64-bit samples.
pub const REPETITION_CUTOFF: u32 = 2;
/// Adaptive-proportion window length in samples (tumbling window).
pub const ADAPTIVE_WINDOW: u32 = 1024;
/// Adaptive-proportion cutoff: more than this many occurrences of the
/// window's first sample inside one window is Unhealthy.
///
/// Derivation basis (documented, not certified): the count of one symbol in
/// a W = 1024 window under a uniform 64-symbol (6-bit) source is
/// Binomial(1024, 1/64) with mean 16 and standard deviation about 3.97, so
/// P(count >= 35) is approximately 2.3e-5 (about 2^-15.4, roughly 24 times
/// the 800-90B 2^-20 significance target). The constant is the model's
/// declared operating point, not a certified 800-90B cutoff; the certified
/// conformance build owns the certified operating point (the residual
/// recorded in the closed CEP-108 ledger row).
pub const ADAPTIVE_PROPORTION_CUTOFF: u32 = 34;

/// Per-test reason code carried by an Unhealthy verdict.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum HealthReason {
    /// The repetition-count test observed a run of at least
    /// [`REPETITION_CUTOFF`] consecutive identical samples.
    RepetitionStreak,
    /// The adaptive-proportion test observed more than
    /// [`ADAPTIVE_PROPORTION_CUTOFF`] occurrences of the window's first
    /// sample within one window.
    ProportionExcess,
}

/// Health verdict for one observed sample.
///
/// `Healthy` is the absence of a recorded failure; `Unhealthy` carries the
/// per-test reason. The verdict is a predicate on the maintained state at
/// observation time: it is recomputed per sample and is not sticky across
/// observations (recovery is observable, and the caller decides the halting
/// policy).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum HealthVerdict {
    /// No failure predicate holds.
    Healthy,
    /// A failure predicate holds; the payload names the test and reason.
    Unhealthy(HealthReason),
}

/// Repetition-count test state (800-90B 4.4.1 family).
///
/// Tracks the last sample and the length of the current run of identical
/// samples. The verdict after each observation is Unhealthy exactly when the
/// run length reaches [`REPETITION_CUTOFF`]. The default state is "no
/// sample observed yet".
#[derive(Default)]
pub struct RepetitionCountTest {
    previous: Option<u64>,
    streak: u32,
}

impl RepetitionCountTest {
    /// Observes one sample and returns the verdict for this observation.
    ///
    /// The verdict is Unhealthy(RepetitionStreak) exactly when the sample
    /// equals the previous sample (the run reaches
    /// [`REPETITION_CUTOFF`]). A different sample restarts the run and the
    /// verdict returns to Healthy.
    // CEP:ID: CS-a85
    // CEP:WHAT: Updates the repetition-run state with one sample and returns the verdict predicate: Unhealthy exactly when the run of identical consecutive samples reaches the cutoff.
    // CEP:WHY: design.md 9.4 and the 800-90B 4.4.1 family: a stuck source repeating its output must be classified before its claims are drained into a seed; totality over the full u64 sample space keeps a malicious source from panicking the monitor.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; observe is total and panic-free over every u64 sample and every reachable state.
    // CEP:ASSUMES: State is built only through observe or Default (enforced by private fields); the streak saturates at u32::MAX, which cannot change any verdict because the cutoff is 2.
    // CEP:COST: O(1): one comparison, one saturating increment, one comparison.
    // CEP:EVIDENCE: cargo test -p civ-rng test_repetition_count_verdicts; Kani harness proof_repetition_count_verdict_total.
    // CEP:SECURITY: The verdict is the repeat predicate only; no sample value or run history crosses the interface (design.md CIV-REQ-009).
    pub fn observe(&mut self, sample: u64) -> HealthVerdict {
        if self.previous == Some(sample) {
            self.streak = self.streak.saturating_add(1);
        } else {
            self.streak = 1;
            self.previous = Some(sample);
        }
        if self.streak >= REPETITION_CUTOFF {
            return HealthVerdict::Unhealthy(HealthReason::RepetitionStreak);
        }
        HealthVerdict::Healthy
    }
}

/// Adaptive-proportion test state (800-90B 4.4.2 family, tumbling window).
///
/// The window tumbles every [`ADAPTIVE_WINDOW`] samples. Within a window the
/// state tracks the window's first sample and how often it recurred. The
/// verdict after each observation is Unhealthy exactly when that recurrence
/// count exceeds [`ADAPTIVE_PROPORTION_CUTOFF`]; the count resets with each
/// new window. The default state is "window empty, nothing tracked".
#[derive(Default)]
pub struct AdaptiveProportionTest {
    window_position: u32,
    tracked: Option<u64>,
    occurrences: u32,
}

impl AdaptiveProportionTest {
    /// Observes one sample and returns the verdict for this observation.
    ///
    /// A window's first sample becomes the tracked value; each later
    /// recurrence of it in the same window increments the occurrence count.
    /// The verdict is computed before the window rolls over, so the final
    /// sample of a failing window still reports
    /// Unhealthy(ProportionExcess). The window rolls when it has held
    /// [`ADAPTIVE_WINDOW`] samples, and the next sample starts a fresh
    /// window as its tracked value.
    // CEP:ID: CS-a86
    // CEP:WHAT: Updates the tumbling-window proportion state with one sample and returns the verdict predicate: Unhealthy exactly when the tracked (first-of-window) sample recurs more than the cutoff inside the current window.
    // CEP:WHY: design.md 9.4 and the 800-90B 4.4.2 family: a biased source concentrating probability on one output must be classified before seeding; the verdict-before-rollover ordering guarantees the alarm is never swallowed by a window boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; observe is total and panic-free over every u64 sample and every reachable state.
    // CEP:ASSUMES: State is built only through observe or Default (enforced by private fields); occurrences <= window length by construction, and saturating increments guard arbitrary histories; only the window's first sample is tracked (a non-first value exceeding the cutoff is not alarmed in this model, declared as the documented subset).
    // CEP:COST: O(1): one branch, one saturating increment, one rollover comparison.
    // CEP:EVIDENCE: cargo test -p civ-rng test_adaptive_proportion_window_verdicts; Kani harness proof_adaptive_proportion_verdict_total.
    // CEP:SECURITY: Total over the full u64 sample space (threat model TM-2); the verdict exposes the classification only, never the tracked value.
    pub fn observe(&mut self, sample: u64) -> HealthVerdict {
        if self.tracked.is_none() {
            self.tracked = Some(sample);
            self.occurrences = 1;
        } else if self.tracked == Some(sample) {
            self.occurrences = self.occurrences.saturating_add(1);
        }
        self.window_position = self.window_position.saturating_add(1);
        let verdict = if self.occurrences > ADAPTIVE_PROPORTION_CUTOFF {
            HealthVerdict::Unhealthy(HealthReason::ProportionExcess)
        } else {
            HealthVerdict::Healthy
        };
        if self.window_position >= ADAPTIVE_WINDOW {
            self.window_position = 0;
            self.tracked = None;
            self.occurrences = 0;
        }
        verdict
    }
}
