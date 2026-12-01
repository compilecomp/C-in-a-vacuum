// CEP:FILE: source/kernel/civ-time/src/mono.rs
// CEP:WHAT: The monotonic-time model: a u64 nanosecond counter with total, wraparound-safe order comparisons (before, after) and forward-distance measurement (elapsed_since), plus the wrapping advance that models the caller-supplied time source.
// CEP:WHY: design.md 16.1 requires time measurement and design.md 2.3 makes the timer subsystem a kernel-initialization component; isolating the clock arithmetic in one total, panic-free model gives every subsystem a shared order relation that survives the u64 wrap instead of per-subsystem ad-hoc comparisons that fail at the 2^64 nanosecond boundary.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: every function is total over its input domain and has no failure path; comparisons never panic and never return an error channel; advance wraps by documented design instead of failing.
// CEP:ASSUMES: The counter domain is 2^64 nanoseconds (about 584.5 years), intervals compared are shorter than half the domain (2^63 nanoseconds, about 292.3 years), and the value is advanced only by the caller's tick deltas (the hardware clock is ticket CEP-116); the antipodal pair exactly 2^63 nanoseconds apart is the one documented ambiguity of the modular order.
// CEP:COST: O(1) per operation; one subtraction and at most two comparisons; no memory access beyond the two counters, no allocation.
// CEP:EVIDENCE: unit tests in source/kernel/civ-time/tests/time_tests.rs; Kani harness proof_monotonic_comparison_totality in source/kernel/civ-time/src/proofs_mono.rs.
// CEP:SECURITY: The model holds no secrets; timestamps are caller data and the order relation is a pure function of its arguments (design.md CIV-REQ-009: no disclosure beyond the arguments).

//! Monotonic time over a wraparound-safe u64 nanosecond counter.

/// Half of the u64 domain: the largest modular distance the order
/// relation classifies.
///
/// The wrap-safety argument (crate docs): a `MonotonicTime` is a point on
/// the circle Z/2^64. For two distinct stamps `a` and `b` exactly one of
/// the two modular directions from `a` to `b` is shorter than
/// `HALF_DOMAIN`; `a.before(b)` holds exactly when the forward direction
/// `b - a (mod 2^64)` is that short one. Any pair whose true separation is
/// below 2^63 nanoseconds is therefore classified consistently no matter
/// where the counter sits relative to the 2^64 wrap, and the only
/// unclassifiable pairs are the antipodal ones separated by exactly
/// 2^63 nanoseconds (neither direction is shorter), which the integration
/// excludes by construction because no kernel interval approaches 292.3
/// years.
// CEP:WHAT: The half-domain constant bounding the classifiable modular distance.
// CEP:WHY: One named constant keeps the wrap-safety threshold (2^63 nanoseconds) explicit at every comparison site instead of a scattered shift literal (standards Law 7).
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: The u64 nanosecond domain; the value is the mathematical half-domain, not a tunable.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: wrap-boundary assertions in test_monotonic_order_and_wrap_safety; Kani harness proof_monotonic_comparison_totality.
pub const HALF_DOMAIN: u64 = 1u64 << 63;

/// A monotonic timestamp: an opaque u64 nanosecond counter.
///
/// The stamp is a point on the circle Z/2^64 (about 584.5 years of
/// nanoseconds). The order methods are total and wraparound-safe: they
/// classify any pair of stamps whose separation is below `HALF_DOMAIN`
/// (2^63 nanoseconds, about 292.3 years) without regard to where the
/// counter sits relative to the wrap, and the antipodal separation of
/// exactly `HALF_DOMAIN` is the single documented ambiguity (both
/// directions are equally long, so neither `before` nor `after` holds).
// CEP:WHAT: The monotonic timestamp structure over one u64 nanosecond counter.
// CEP:WHY: design.md 16.1 time measurement needs one shared clock model; a plain private-field struct keeps the counter inspectable only through the total comparison and distance methods, so no subsystem can re-derive a broken order relation from the raw value.
// CEP:STATUS: complete
// CEP:FAILURE: none; the structure itself has no failure paths, and every method is total.
// CEP:ASSUMES: The counter advances only through advance (caller-supplied deltas, hardware clock is ticket CEP-116); intervals compared are below HALF_DOMAIN nanoseconds.
// CEP:COST: O(1) per method; Copy type with no drop glue and one u64 of state.
// CEP:EVIDENCE: unit tests in tests/time_tests.rs; Kani harness proof_monotonic_comparison_totality.
// CEP:SECURITY: Private field; the stamp is opaque outside the crate's methods.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct MonotonicTime {
    nanos: u64,
}

impl MonotonicTime {
    /// Builds a stamp from a raw nanosecond counter value.
    ///
    /// Every u64 is a legal stamp; the caller owns the meaning of the
    /// origin.
    // CEP:WHAT: Constructs a monotonic stamp from a raw nanosecond counter value.
    // CEP:WHY: The model must be constructible from a caller's clock snapshot at the kernel integration boundary; a const constructor keeps the origin decision with the caller.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all u64 values.
    // CEP:ASSUMES: The value is a nanosecond counter; wrap semantics are the structure's.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: construction across the test matrix in tests/time_tests.rs.
    #[inline]
    pub const fn from_nanos(nanos: u64) -> Self {
        Self { nanos }
    }

    /// The raw nanosecond counter value.
    // CEP:WHAT: Returns the raw u64 nanosecond counter.
    // CEP:WHY: Logging and persistence need the wire form; one accessor marks the boundary where the opaque stamp becomes a raw value again.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one register move.
    // CEP:EVIDENCE: assertions across the test matrix in tests/time_tests.rs.
    #[inline]
    pub const fn nanos(self) -> u64 {
        self.nanos
    }

    /// Advances the counter by a caller-supplied nanosecond delta,
    /// wrapping at the 2^64 boundary.
    ///
    /// Wrapping is the documented behavior, not an accident: the order
    /// methods remain consistent across the wrap for every interval below
    /// `HALF_DOMAIN`, so the counter may run forever and comparisons stay
    /// valid. A delta of `d` added at `u64::MAX - k` lands at `d - k - 1`
    /// nanoseconds.
    // CEP:ID: CS-a111
    // CEP:WHAT: Advances the monotonic counter by a delta with documented wrapping arithmetic.
    // CEP:WHY: design.md 2.3 and 16.1 make the time source a kernel component, but the model deliberately holds no hardware: the only mutation is the caller-fed delta, and its wrap behavior must be the one the order methods are proven safe under, stated once (Kani harness proof_monotonic_comparison_totality checks the MAX-to-zero crossing).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the function is total over every (u64, u64) pair and wraps instead of failing by documented design (the alternative, failing at the boundary, would make every caller re-derive a wrap policy).
    // CEP:ASSUMES: delta_ns is a duration, not a point in time; the hardware counter that produces it is the CEP-116 integration.
    // CEP:COST: O(1); one wrapping addition, no allocation, no locks.
    // CEP:EVIDENCE: wrap assertions in test_monotonic_order_and_wrap_safety; Kani harness proof_monotonic_comparison_totality.
    // CEP:SECURITY: The delta is untrusted caller input; a forged delta can move the counter arbitrarily but cannot make the order methods panic or misclassify sub-half-domain intervals.
    #[inline]
    pub fn advance(&mut self, delta_ns: u64) {
        self.nanos = self.nanos.wrapping_add(delta_ns);
    }

    /// True when this stamp precedes `other` on the modular circle.
    ///
    /// `a.before(b)` holds exactly when the forward modular distance
    /// `b - a (mod 2^64)` is nonzero and below `HALF_DOMAIN`. The relation
    /// is total for all pairs except the antipodal pair at exactly
    /// `HALF_DOMAIN` separation (neither direction is shorter), and it is
    /// antisymmetric: `a.before(b)` implies `!b.before(a)` whenever the
    /// pair is classifiable.
    // CEP:ID: CS-a112
    // CEP:WHAT: Decides the wraparound-safe before relation between two monotonic stamps.
    // CEP:WHY: Every timeout, lease, and scheduling comparison in the kernel depends on an order that stays correct as the u64 nanosecond counter approaches and crosses 2^64 (about 584.5 years of uptime); one proven relation replaces per-subsystem comparisons that silently break at the wrap (design.md 16.1 time measurement; CIV-REQ-001).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the function is total over all (u64, u64) pairs and returns false for the antipodal separation instead of panicking (the documented ambiguity).
    // CEP:ASSUMES: Compared intervals are below HALF_DOMAIN nanoseconds (about 292.3 years); the antipodal case is the caller's documented residual.
    // CEP:COST: O(1); one wrapping subtraction and two comparisons; const-evaluable, no allocation.
    // CEP:EVIDENCE: boundary assertions in test_monotonic_order_and_wrap_safety; Kani harness proof_monotonic_comparison_totality (full symbolic u64 pairs).
    // CEP:SECURITY: Pure function of its arguments; no state, no disclosure (CIV-REQ-009).
    #[inline]
    pub const fn before(self, other: MonotonicTime) -> bool {
        let forward = other.nanos.wrapping_sub(self.nanos);
        forward != 0 && forward < HALF_DOMAIN
    }

    /// True when this stamp follows `other` on the modular circle.
    ///
    /// Exactly the converse of `other.before(self)`, so the two relations
    /// never both hold for a classifiable pair.
    // CEP:WHAT: Decides the wraparound-safe after relation between two monotonic stamps.
    // CEP:WHY: Readability: deadline checks read as deadline.after(now) instead of now.before(deadline); delegating to before keeps one order relation in the crate.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all stamp pairs.
    // CEP:ASSUMES: Same domain assumptions as before.
    // CEP:COST: O(1); one delegated call.
    // CEP:EVIDENCE: assertions across the test matrix; Kani harness proof_monotonic_comparison_totality checks the anticommutativity premise.
    #[inline]
    pub const fn after(self, other: MonotonicTime) -> bool {
        other.before(self)
    }

    /// The forward modular distance from `earlier` to this stamp.
    ///
    /// The value is exact when `earlier` precedes this stamp (or equals
    /// it). When the true separation is `HALF_DOMAIN` or more, the modular
    /// distance wraps and the order classification flips; the caller
    /// detects that case with `before`/`after`, which is why the two
    /// methods are the classification authority and this method is the
    /// measurement.
    // CEP:ID: CS-a113
    // CEP:WHAT: Measures the forward modular distance between two monotonic stamps.
    // CEP:WHY: design.md 16.1 time measurement needs intervals (latency, runtime, timeout remainder), and the interval must be the modular forward distance, not a checked subtraction that fails or a naive subtraction that goes catastrophically wrong at the wrap; the exactness condition and its flip are stated here so callers do not re-derive them (CIV-REQ-001).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the function is total over all stamp pairs and returns the modular distance (the wrap behavior is the documented contract; the caller classifies with before/after first).
    // CEP:ASSUMES: The measurement is meaningful when earlier is at or before self in the modular order; separations of HALF_DOMAIN or more wrap by design.
    // CEP:COST: O(1); one wrapping subtraction; const-evaluable, no allocation.
    // CEP:EVIDENCE: distance and wrap assertions in test_monotonic_order_and_wrap_safety; Kani harness proof_monotonic_comparison_totality.
    // CEP:SECURITY: Pure function of its arguments (CIV-REQ-009).
    #[inline]
    pub const fn elapsed_since(self, earlier: MonotonicTime) -> u64 {
        self.nanos.wrapping_sub(earlier.nanos)
    }
}
