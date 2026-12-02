// CEP:FILE: source/kernel/civ-syscall/src/dispatch.rs
// CEP:WHAT: The dispatcher: the fixed number-args-gate pipeline over one request, the modeled per-operation outcomes, the outcome classes, and the saturating denial audit that records every dispatch attempt.
// CEP:WHY: design.md 12.4 makes the system-call ABI the single entry surface of the kernel and design.md 9.2 default-deny rules require every request to pass validation and capability checks before any operation runs; one dispatcher with a fixed fail-closed order (unknown numbers never reach argument validation, invalid arguments never reach the gate) is the kernel's single entry gate, and the audit counter gives the denial statistics design.md 9.2 audit records require.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: every step fails closed with the exact typed SyscallError and records its outcome class in the audit before returning; no path panics; the only mutation on any path is the single audit counter increment; denial outcomes are modeled values (the real kernel-op backing is ticket CEP-147).
// CEP:ASSUMES: The argument words and token are untrusted (threat model TM-2, TM-3); the capability view and fd validator are kernel-side trusted inputs (design.md 3.2); audit counters are u32 with saturating increments (the documented saturation policy: a counter at u32::MAX holds instead of wrapping).
// CEP:COST: O(1) per dispatch: one registry match, the per-op validator chain, the gate chain, one outcome construction, one saturating increment; no loops, no allocation.
// CEP:EVIDENCE: adversarial matrix in source/kernel/civ-syscall/tests/syscall_tests.rs; Kani harnesses proof_dispatch_unknown_total (src/proofs.rs) and proof_audit_counter_saturates (src/proofs_audit.rs).
// CEP:SECURITY: The dispatcher is the kernel's entry gate: number, arguments, and token are untrusted (threat model TM-2: malicious caller) and the token is a forgeable bit pattern (threat model TM-3), so no kernel operation is reached before all three checks pass.

//! The syscall dispatcher, its outcomes, and its denial audit.

use crate::args::{validate, CallerArgs};
use crate::error::SyscallError;
use crate::gate::{check, CapabilityView};
use crate::number::{Nr, Op};

/// The modeled descriptor `Open` returns until the VFS backing lands.
// CEP:WHAT: The modeled open-result descriptor constant.
// CEP:WHY: The outcome must echo a descriptor-shaped value while the real mint lives in civ-vfs (ticket CEP-147); the value is the first descriptor above the three stdio descriptors, a documented model fact.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Model value; the CEP-147 wiring replaces it with the table's mint.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: open outcome assertions in tests/syscall_tests.rs.
pub const MODEL_OPEN_FD: u32 = 3;

/// The modeled process identifier `Spawn` returns until the process
/// manager backing lands.
// CEP:WHAT: The modeled spawn-result pid constant.
// CEP:WHY: The outcome must echo a pid-shaped value while the real allocator lives in civ-proc (design.md 3.2 process identifier allocator; ticket CEP-147); the value is the initial modeled pid, a documented model fact.
// CEP:STATUS: complete
// CEP:FAILURE: none; constant definition.
// CEP:ASSUMES: Model value; the CEP-147 wiring replaces it with the allocator's mint.
// CEP:COST: compile-time only.
// CEP:EVIDENCE: spawn outcome assertions in tests/syscall_tests.rs.
pub const MODEL_SPAWN_PID: u64 = 1;

/// The modeled result of one allowed dispatch.
///
/// Every variant echoes the validated request: the descriptor, count,
/// address, length, channel, or code the caller presented (validated
/// but not executed). The real kernel operations behind these shapes
/// (civ-vfs, civ-vmm, civ-proc, civ-ipc) are ticket CEP-147; until
/// that wiring, an `Ok` outcome means "the request passed every gate
/// with exactly these words", never "the side effect happened".
// CEP:WHAT: The modeled per-operation outcome set.
// CEP:WHY: design.md 12.4 requires the ABI to define its operation results; a closed enum over the eleven operations keeps the dispatch result total, typed, and side-effect free so the model is host-testable and the outcomes are the exact wiring surface for ticket CEP-147.
// CEP:STATUS: complete
// CEP:FAILURE: none; the type is total data and carries no failure modes (failures are SyscallError values).
// CEP:ASSUMES: Read/Write counts are the requested lengths (the real counts are the VFS's to report per CEP-147); descriptor fields are exact u32 narrowings of validated words; channel and exit-code fields are raw validated-to-window words passed through.
// CEP:COST: O(1) construction; Copy-sized enums, the largest variant carries two u64 words.
// CEP:EVIDENCE: outcome-shape assertions across tests/syscall_tests.rs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SyscallOutcome {
    /// `Read` passed every gate: descriptor and requested count.
    BytesRead {
        /// The validated descriptor word.
        fd: u32,
        /// The requested byte count.
        count: u64,
    },
    /// `Write` passed every gate: descriptor and requested count.
    BytesWritten {
        /// The validated descriptor word.
        fd: u32,
        /// The requested byte count.
        count: u64,
    },
    /// `Open` passed every gate: the modeled minted descriptor.
    Opened {
        /// The modeled descriptor (ticket CEP-147 replaces the mint).
        fd: u32,
    },
    /// `Close` passed every gate: the closed descriptor.
    Closed {
        /// The validated descriptor word.
        fd: u32,
    },
    /// `MapMemory` passed every gate: address and length.
    Mapped {
        /// The page-aligned mapping address.
        addr: u64,
        /// The page-multiple mapping length.
        len: u64,
    },
    /// `UnmapMemory` passed every gate: address and length.
    Unmapped {
        /// The page-aligned mapping address.
        addr: u64,
        /// The page-multiple mapping length.
        len: u64,
    },
    /// `Spawn` passed every gate: the modeled pid.
    Spawned {
        /// The modeled process identifier (ticket CEP-147 replaces the mint).
        pid: u64,
    },
    /// `Exit` passed every gate: the exit code.
    Exited {
        /// The raw exit-code word.
        code: u64,
    },
    /// `SendIpc` passed every gate: channel and requested count.
    Sent {
        /// The raw channel word.
        channel: u64,
        /// The requested byte count.
        count: u64,
    },
    /// `RecvIpc` passed every gate: channel and requested capacity.
    Received {
        /// The raw channel word.
        channel: u64,
        /// The requested byte capacity.
        count: u64,
    },
    /// `Yield` passed every gate.
    Yielded,
}

/// The audit class of one dispatch attempt.
// CEP:WHAT: The four-way classification of a dispatch attempt outcome.
// CEP:WHY: design.md 9.2 audit records need the denial reason class per request; the four classes mirror the pipeline stages so the audit can be asserted exact per attempt (Kani harness proof_audit_counter_saturates).
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data.
// CEP:ASSUMES: Exactly one class per attempt.
// CEP:COST: Copy enum.
// CEP:EVIDENCE: per-class counter assertions in tests/syscall_tests.rs and proof_audit_counter_saturates.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum OutcomeClass {
    /// The request passed every gate.
    Allowed,
    /// The request failed argument validation.
    DeniedValidation,
    /// The request failed the capability gate.
    DeniedCapability,
    /// The number failed registry classification.
    UnknownNumber,
}

/// The denial audit: one saturating u32 counter per outcome class.
///
/// Saturation policy (documented): a counter increments exactly once
/// per attempt in its class until it reaches `u32::MAX`, then holds
/// forever. A saturated counter is a stuck maximum, never a wrapped
/// zero, so the audit fails loud rather than silently resetting. The
/// audit is a statistic only: no dispatch decision reads it.
// CEP:WHAT: The saturating four-counter denial audit.
// CEP:WHY: design.md 9.2 requires audit records of denials; u32 counters with saturating increments bound the storage and the arithmetic (no wrap-around silence), and the Kani harness proof_audit_counter_saturates proves the exact increment-until-saturation semantics over a bounded dispatch sequence.
// CEP:STATUS: complete
// CEP:FAILURE: none; record is total and saturating; no counter can decrease or wrap.
// CEP:ASSUMES: Counters are u32; the saturation bound is u32::MAX; single-owner (design.md 3.5 locking is a later increment).
// CEP:COST: O(1) per record; four saturating additions across the four arms, one taken.
// CEP:EVIDENCE: saturation and per-class assertions in tests/syscall_tests.rs; Kani harness proof_audit_counter_saturates.
// CEP:SECURITY: The audit counts denials only; it stores no argument words or tokens (design.md CIV-REQ-009: no disclosure).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Audit {
    allowed: u32,
    denied_validation: u32,
    denied_capability: u32,
    unknown_number: u32,
}

impl Audit {
    /// A zeroed audit.
    // CEP:WHAT: Constructs a fresh all-zero audit.
    // CEP:WHY: The dispatcher starts with empty statistics; a const constructor keeps the entry cheap and the type Default-compatible.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: construction across tests/syscall_tests.rs.
    #[inline]
    pub const fn new() -> Self {
        Self {
            allowed: 0,
            denied_validation: 0,
            denied_capability: 0,
            unknown_number: 0,
        }
    }

    /// An audit with caller-seeded counters.
    ///
    /// Seeding exists so tests and the integration can place a counter
    /// at its saturation boundary; the values are trusted kernel-side
    /// state.
    // CEP:WHAT: Constructs an audit from four explicit counter values.
    // CEP:WHY: The saturation policy must be observable at the u32::MAX boundary, which a zeroed counter reaches only after u32::MAX attempts; seeding makes the boundary reachable in tests and proofs.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all u32 quadruples.
    // CEP:ASSUMES: The caller is trusted kernel-side code.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: saturation assertions in tests/syscall_tests.rs.
    #[inline]
    pub const fn from_counts(
        allowed: u32,
        denied_validation: u32,
        denied_capability: u32,
        unknown_number: u32,
    ) -> Self {
        Self {
            allowed,
            denied_validation,
            denied_capability,
            unknown_number,
        }
    }

    /// The `Allowed` counter.
    // CEP:WHAT: Reads the allowed counter.
    // CEP:WHY: Audit reporting needs the per-class totals.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: counter assertions across tests/syscall_tests.rs.
    #[inline]
    pub const fn allowed(&self) -> u32 {
        self.allowed
    }

    /// The `DeniedValidation` counter.
    // CEP:WHAT: Reads the validation-denial counter.
    // CEP:WHY: Audit reporting needs the per-class totals.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: counter assertions across tests/syscall_tests.rs.
    #[inline]
    pub const fn denied_validation(&self) -> u32 {
        self.denied_validation
    }

    /// The `DeniedCapability` counter.
    // CEP:WHAT: Reads the capability-denial counter.
    // CEP:WHY: Audit reporting needs the per-class totals.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: counter assertions across tests/syscall_tests.rs.
    #[inline]
    pub const fn denied_capability(&self) -> u32 {
        self.denied_capability
    }

    /// The `UnknownNumber` counter.
    // CEP:WHAT: Reads the unknown-number counter.
    // CEP:WHY: Audit reporting needs the per-class totals.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: counter assertions across tests/syscall_tests.rs.
    #[inline]
    pub const fn unknown_number(&self) -> u32 {
        self.unknown_number
    }

    /// Records one attempt outcome with the saturating increment.
    // CEP:ID: CS-d249
    // CEP:WHAT: Increments exactly the counter of the recorded class, saturating at u32::MAX.
    // CEP:WHY: design.md 9.2 audit records require every denial counted; the saturation policy (documented in the type) must be a single total function so the Kani harness proof_audit_counter_saturates can prove increments-exactly-once-until-saturation with no wrap over a bounded dispatch sequence.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all four classes and all counter values; a saturated counter holds its maximum.
    // CEP:ASSUMES: u32 counters; single-owner audit.
    // CEP:COST: O(1); one saturating addition.
    // CEP:EVIDENCE: saturation assertions in tests/syscall_tests.rs; Kani harness proof_audit_counter_saturates.
    #[inline]
    pub fn record(&mut self, class: OutcomeClass) {
        match class {
            OutcomeClass::Allowed => self.allowed = self.allowed.saturating_add(1),
            OutcomeClass::DeniedValidation => {
                self.denied_validation = self.denied_validation.saturating_add(1)
            }
            OutcomeClass::DeniedCapability => {
                self.denied_capability = self.denied_capability.saturating_add(1)
            }
            OutcomeClass::UnknownNumber => {
                self.unknown_number = self.unknown_number.saturating_add(1)
            }
        }
    }
}

/// Maps an error to the audit class of the attempt that produced it.
// CEP:ID: CS-d250
// CEP:WHAT: Classifies every SyscallError variant into its audit outcome class.
// CEP:WHY: The audit counts classes, not variants, and the mapping from the closed error set to the four classes must be one total auditable function so statistics and dispatch agree exactly on which stage denied a request.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the closed variant set with the wildcard arm as the validation class.
// CEP:ASSUMES: The error came from a dispatch attempt.
// CEP:COST: O(1); one match.
// CEP:EVIDENCE: class assertions across tests/syscall_tests.rs.
#[inline]
pub const fn class_of_error(error: &SyscallError) -> OutcomeClass {
    match error {
        SyscallError::UnknownNumber { nr: _ } => OutcomeClass::UnknownNumber,
        SyscallError::CapabilityMissing | SyscallError::CapabilityStale => {
            OutcomeClass::DeniedCapability
        }
        _ => OutcomeClass::DeniedValidation,
    }
}

/// Routes a validated operation to its modeled outcome.
// CEP:WHAT: Constructs the per-operation modeled outcome from the validated words.
// CEP:WHY: The dispatch result must echo the exact validated request (ticket CEP-147 consumes these shapes); centralizing the routing in one match keeps the echo table auditable against the argument layout table of args.rs.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the closed operation set (the wildcard-free match is exhaustive by construction).
// CEP:ASSUMES: The words were validated for this operation by validate; descriptor words are at most FD_VALUE_MAX so the u32 narrowing is exact.
// CEP:COST: O(1); one match and one structure construction.
// CEP:EVIDENCE: outcome-shape assertions in tests/syscall_tests.rs.
#[inline]
fn modeled_outcome(op: Op, args: &CallerArgs) -> SyscallOutcome {
    match op {
        Op::Read => SyscallOutcome::BytesRead {
            fd: args.a0 as u32,
            count: args.a2,
        },
        Op::Write => SyscallOutcome::BytesWritten {
            fd: args.a0 as u32,
            count: args.a2,
        },
        Op::Open => SyscallOutcome::Opened { fd: MODEL_OPEN_FD },
        Op::Close => SyscallOutcome::Closed { fd: args.a0 as u32 },
        Op::MapMemory => SyscallOutcome::Mapped {
            addr: args.a0,
            len: args.a1,
        },
        Op::UnmapMemory => SyscallOutcome::Unmapped {
            addr: args.a0,
            len: args.a1,
        },
        Op::Spawn => SyscallOutcome::Spawned {
            pid: MODEL_SPAWN_PID,
        },
        Op::Exit => SyscallOutcome::Exited { code: args.a0 },
        Op::SendIpc => SyscallOutcome::Sent {
            channel: args.a0,
            count: args.a2,
        },
        Op::RecvIpc => SyscallOutcome::Received {
            channel: args.a0,
            count: args.a2,
        },
        Op::Yield => SyscallOutcome::Yielded,
    }
}

/// Runs one syscall request through the full pipeline.
///
/// The fixed fail-closed order: the number is classified first (an
/// unknown number audits as `UnknownNumber` and returns
/// `SyscallError::UnknownNumber` without touching any argument word),
/// then the arguments are validated (`DeniedValidation` on the first
/// failing rule), then the capability gate runs (`DeniedCapability`),
/// and only then is the modeled outcome built and the attempt audited
/// as `Allowed`. On success returns the modeled `SyscallOutcome`; the
/// real kernel-op backing is ticket CEP-147.
// CEP:ID: CS-d248
// CEP:WHAT: Dispatches one (args, token, view, fd validator) request through classification, validation, and the capability gate to a modeled outcome, auditing the class.
// CEP:WHY: design.md 12.4 requires a single system-call ABI surface and design.md 9.2 requires default-deny with audit records; one total dispatcher with the documented early-return order is that surface, and the Kani harness proof_dispatch_unknown_total proves the unknown-number arm over the full symbolic u64 number space while proof_audit_counter_saturates proves the per-attempt audit exactness.
// CEP:STATUS: complete
// CEP:FAILURE: fails closed with the exact typed error of the first failing stage; unknown numbers never reach argument validation; validation failures never reach the gate; the only mutation on any path is the single audit increment.
// CEP:ASSUMES: The args and token are untrusted (threat model TM-2, TM-3); the view and fd_valid are kernel-side trusted; the audit is caller-owned state mutated only through record.
// CEP:COST: O(1); the classification match, the per-op validator chain, the gate chain, one outcome construction, one saturating increment.
// CEP:EVIDENCE: adversarial matrix across tests/syscall_tests.rs; Kani harnesses proof_dispatch_unknown_total and proof_audit_counter_saturates.
// CEP:SECURITY: This is the kernel's entry gate: every untrusted field is classified before use and the token is checked against the trusted view (threat model TM-2, TM-3; design.md 9.1, 9.2).
pub fn dispatch(
    args: &CallerArgs,
    token: u64,
    caps: &CapabilityView,
    fd_valid: fn(u64) -> bool,
    audit: &mut Audit,
) -> Result<SyscallOutcome, SyscallError> {
    let op = match Nr::from_raw(args.number).classify() {
        crate::number::NrClass::Known(op) => op,
        crate::number::NrClass::Unknown => {
            audit.record(OutcomeClass::UnknownNumber);
            return Err(SyscallError::UnknownNumber { nr: args.number });
        }
    };
    if let Err(error) = validate(op, args, fd_valid) {
        audit.record(OutcomeClass::DeniedValidation);
        return Err(error);
    }
    if let Err(error) = check(op, token, caps) {
        audit.record(OutcomeClass::DeniedCapability);
        return Err(error);
    }
    audit.record(OutcomeClass::Allowed);
    Ok(modeled_outcome(op, args))
}
