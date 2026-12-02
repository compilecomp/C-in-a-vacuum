// CEP:FILE: source/kernel/civ-syscall/tests/syscall_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the syscall dispatch model: unknown-number fail-closure, arity mismatches, kernel and hole pointers, zero and window-exceeding lengths, misaligned buffers and mappings, over-bound and delegate-rejected descriptors, capability-gate missing/stale denials, the allowed-outcome shapes with audit accounting, and audit saturation with errno stability.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 12.4 and 9.1/9.2 make the entry gate's typed fail-closed behavior the property the kernel trusts before the CEP-146 hardware entry and the CEP-147 kernel-op backing land, and the closed error taxonomy demands every arm asserted at least once.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target with test-only std allocation for the capability-view backing slices; the code under test is no_std, allocates nothing, and holds no hardware; the fd delegates stand in for the CEP-147 descriptor table.
// CEP:COST: offline test execution; CC-class evidence generation, runtime cost irrelevant.
// CEP:EVIDENCE: cargo test -p civ-syscall output.
// CEP:SECURITY: Scenarios model the threat-model adversaries TM-2 (arbitrary numbers, argument words, lengths, and counts) and TM-3 (forged, stale, and null capability tokens).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-syscall dispatch, validate, gate check, Audit, and every SyscallError arm plus the errno table
// CEP:TEST-QUOTA: 10 scenarios per change; Kani bounded proofs per the proofs.rs, proofs_args.rs, proofs_gate.rs, proofs_errno.rs, and proofs_audit.rs harness modules (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%); happy paths embedded inside the adversarial scenarios (the gate's allow arm and the allowed-outcome audit scenario)
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-syscall output

use civ_syscall::args::{CallerArgs, FD_VALUE_MAX, KERNEL_BASE, PAGE_ALIGNMENT, USER_TOP};
use civ_syscall::dispatch::{class_of_error, dispatch, Audit, OutcomeClass, SyscallOutcome};
use civ_syscall::errno::{errno_of, is_civ_errno, ERRNO_BASE, ERRNO_LIMIT, ERRNO_UNKNOWN_NUMBER};
use civ_syscall::gate::{check, pack_handle, CapEntry, CapabilityView, OpCapability, TOKEN_NONE};
use civ_syscall::number::{Op, NR_LAST, NR_MAP_MEMORY, NR_READ, NR_YIELD};
use civ_syscall::SyscallError;

// Scenario capability-slot geometry (three live slots) and forged tokens.
const SLOT_FSREAD: u32 = 0;
const SLOT_MEMMAP: u32 = 1;
const SLOT_SCHED: u32 = 2;
const SLOT_OUT_OF_RANGE: u32 = 3;
const GEN_LIVE: u32 = 7;
const GEN_ALT: u32 = 9;
const GEN_YIELD: u32 = 5;
const GEN_STALE: u32 = 3;
const TOKEN_LIVE: u64 = pack_handle(SLOT_FSREAD, GEN_LIVE);
const TOKEN_MEMMAP: u64 = pack_handle(SLOT_MEMMAP, GEN_ALT);
const TOKEN_SCHED: u64 = pack_handle(SLOT_SCHED, GEN_YIELD);
const TOKEN_OUT_OF_RANGE: u64 = pack_handle(SLOT_OUT_OF_RANGE, GEN_LIVE);
const TOKEN_STALE: u64 = pack_handle(SLOT_FSREAD, GEN_STALE);

// Scenario argument fixtures.
const VALID_FD: u64 = 3;
const GOOD_PTR: u64 = 0x1000;
const UNALIGNED_PTR: u64 = 0x1001;
const GOOD_LEN: u64 = 16;
const MAP_LEN: u64 = PAGE_ALIGNMENT * 2;
const MAP_LEN_ODD: u64 = PAGE_ALIGNMENT + 8;
const RECORD_SPAN: u32 = 3;
const AUDIT_HEADROOM: u32 = 2;
const ALLOWED_COUNT: u32 = 3;

/// The always-accepting descriptor delegate.
// CEP:WHAT: The test fd delegate that accepts every descriptor.
// CEP:WHY: Scenarios isolate the stage under test, so the descriptor arm must not be the denial cause outside the descriptor scenario.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: Stands in for the CEP-147 descriptor table's acceptance.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
fn allow_fd(_fd: u64) -> bool {
    true
}

/// The always-rejecting descriptor delegate.
// CEP:WHAT: The test fd delegate that rejects every descriptor.
// CEP:WHY: The delegate-denial arm of FdInvalid needs a predicate that rejects while the value stays in bound.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: Stands in for the CEP-147 descriptor table's rejection.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
fn reject_fd(_fd: u64) -> bool {
    false
}

/// The three-slot capability view of every scenario.
// CEP:WHAT: Builds the shared scenario capability view.
// CEP:WHY: One fixture view keeps the gate scenarios comparable across tests (wrong class, stale, out-of-range, and the three allow tokens).
// CEP:STATUS: complete
// CEP:FAILURE: none; total fixture constructor.
// CEP:ASSUMES: Test-only std allocation for the backing.
// CEP:COST: O(1) per call.
// CEP:EVIDENCE: cargo test -p civ-syscall.
fn scenario_entries() -> Vec<CapEntry> {
    vec![
        CapEntry {
            class: OpCapability::FsRead,
            generation: GEN_LIVE,
        },
        CapEntry {
            class: OpCapability::MemMap,
            generation: GEN_ALT,
        },
        CapEntry {
            class: OpCapability::SchedYield,
            generation: GEN_YIELD,
        },
    ]
}

/// A Read request with an explicit word count.
// CEP:WHAT: Builds the Read scenario request.
// CEP:WHY: The arity scenario needs word counts that differ from the Read arity while the other scenarios pass it.
// CEP:STATUS: complete
// CEP:FAILURE: none; total fixture constructor.
// CEP:ASSUMES: Test-only construction of raw untrusted words.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
fn read_args(fd: u64, ptr: u64, len: u64, words: u32) -> CallerArgs {
    CallerArgs {
        number: NR_READ,
        a0: fd,
        a1: ptr,
        a2: len,
        a3: 0,
        word_count: words,
    }
}

/// A MapMemory request with an explicit word count.
// CEP:WHAT: Builds the MapMemory scenario request.
// CEP:WHY: The mapping-shape scenarios (aligned, page-multiple, odd length) need a raw request fixture.
// CEP:STATUS: complete
// CEP:FAILURE: none; total fixture constructor.
// CEP:ASSUMES: Test-only construction of raw untrusted words.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
fn map_args(addr: u64, len: u64, words: u32) -> CallerArgs {
    CallerArgs {
        number: NR_MAP_MEMORY,
        a0: addr,
        a1: len,
        a2: 0,
        a3: 0,
        word_count: words,
    }
}

/// Unknown numbers fail closed before argument inspection.
// CEP:WHAT: An out-of-registry number returns UnknownNumber echoing the number and audits exactly one unknown attempt.
// CEP:WHY: Threat model TM-2 (arbitrary syscall numbers): the registry must deny unallocated numbers without touching arguments or the gate.
// CEP:STATUS: complete
// CEP:FAILURE: assertion failure aborts the test run.
// CEP:ASSUMES: scenario view and a valid-shaped request; the number is one past the registry ceiling.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
// CEP:SECURITY: TM-2 malicious caller.
#[test]
fn test_dispatch_unknown_number_fails_closed() {
    let entries = scenario_entries();
    let view = CapabilityView::from_entries(&entries);
    let mut audit = Audit::new();
    let mut args = read_args(VALID_FD, GOOD_PTR, GOOD_LEN, Op::Read.arity());
    args.number = NR_LAST + 1;
    let decision = dispatch(&args, TOKEN_LIVE, &view, allow_fd, &mut audit);
    assert!(matches!(
        decision,
        Err(SyscallError::UnknownNumber { nr }) if nr == NR_LAST + 1
    ));
    assert_eq!(audit.unknown_number(), 1);
    assert_eq!(
        audit.allowed() + audit.denied_validation() + audit.denied_capability(),
        0
    );
    assert_eq!(
        class_of_error(&SyscallError::UnknownNumber { nr: 0 }),
        OutcomeClass::UnknownNumber
    );
}

/// Word counts below and above the Read arity reject as BadArity.
// CEP:WHAT: Short and long argument lists both fail the arity gate and audit as validation denials.
// CEP:WHY: Threat model TM-2 (arbitrary argument shapes): the exact wire arity must hold before any word is interpreted.
// CEP:STATUS: complete
// CEP:FAILURE: assertion failure aborts the test run.
// CEP:ASSUMES: scenario view with a live token so only the arity differs.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
// CEP:SECURITY: TM-2 malicious caller.
#[test]
fn test_dispatch_arity_mismatch_rejected() {
    let entries = scenario_entries();
    let view = CapabilityView::from_entries(&entries);
    let mut audit = Audit::new();
    let short_args = read_args(VALID_FD, GOOD_PTR, GOOD_LEN, Op::Close.arity());
    let long_args = read_args(VALID_FD, GOOD_PTR, GOOD_LEN, Op::Read.arity() + 1);
    let first = dispatch(&short_args, TOKEN_LIVE, &view, allow_fd, &mut audit);
    let second = dispatch(&long_args, TOKEN_LIVE, &view, allow_fd, &mut audit);
    assert!(
        matches!(first, Err(SyscallError::BadArity))
            && matches!(second, Err(SyscallError::BadArity))
    );
    assert_eq!(audit.denied_validation(), 2);
    assert_eq!(
        class_of_error(&SyscallError::BadArity),
        OutcomeClass::DeniedValidation
    );
}

/// Kernel-half pointers reject as BadPointer.
// CEP:WHAT: Pointers at the kernel base and at the u64 maximum both classify as BadPointer.
// CEP:WHY: Threat model TM-2 (kernel-pointer smuggling): user requests must never name kernel memory.
// CEP:STATUS: complete
// CEP:FAILURE: assertion failure aborts the test run.
// CEP:ASSUMES: aligned pointers so only the window differs.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
// CEP:SECURITY: TM-2 malicious caller.
#[test]
fn test_dispatch_kernel_pointer_rejected() {
    let entries = scenario_entries();
    let view = CapabilityView::from_entries(&entries);
    let mut audit = Audit::new();
    let base_args = read_args(VALID_FD, KERNEL_BASE, GOOD_LEN, Op::Read.arity());
    let top_args = read_args(VALID_FD, u64::MAX, GOOD_LEN, Op::Read.arity());
    let base = dispatch(&base_args, TOKEN_LIVE, &view, allow_fd, &mut audit);
    let top = dispatch(&top_args, TOKEN_LIVE, &view, allow_fd, &mut audit);
    assert!(matches!(base, Err(SyscallError::BadPointer)));
    assert!(matches!(top, Err(SyscallError::BadPointer)));
    assert_eq!(audit.denied_validation(), 2);
}

/// Canonical-hole pointers reject as NonCanonical.
// CEP:WHAT: Pointers at the hole bottom and the hole top classify as NonCanonical.
// CEP:WHY: Threat model TM-2 (non-canonical addresses): the hole between the user window and the kernel half is a distinct typed rejection so callers cannot probe the address layout.
// CEP:STATUS: complete
// CEP:FAILURE: assertion failure aborts the test run.
// CEP:ASSUMES: aligned pointers so only the window differs.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
// CEP:SECURITY: TM-2 malicious caller.
#[test]
fn test_dispatch_non_canonical_pointer_rejected() {
    let entries = scenario_entries();
    let view = CapabilityView::from_entries(&entries);
    let mut audit = Audit::new();
    let hole_bottom = read_args(VALID_FD, USER_TOP, GOOD_LEN, Op::Read.arity());
    let hole_top = read_args(VALID_FD, KERNEL_BASE - 1, GOOD_LEN, Op::Read.arity());
    let bottom = dispatch(&hole_bottom, TOKEN_LIVE, &view, allow_fd, &mut audit);
    let top = dispatch(&hole_top, TOKEN_LIVE, &view, allow_fd, &mut audit);
    assert!(matches!(bottom, Err(SyscallError::NonCanonical)));
    assert!(matches!(top, Err(SyscallError::NonCanonical)));
    assert_eq!(audit.denied_validation(), 2);
}

/// Zero, window-exceeding, and wrapping lengths reject as BadLength.
// CEP:WHAT: A zero length, a length whose sum leaves the user window, and a length whose sum wraps the u64 all classify as BadLength.
// CEP:WHY: Threat model TM-2 (length smuggling): ranges must be nonzero, stay inside the user window, and not wrap the address arithmetic.
// CEP:STATUS: complete
// CEP:FAILURE: assertion failure aborts the test run.
// CEP:ASSUMES: aligned user pointers so only the length differs.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
// CEP:SECURITY: TM-2 malicious caller.
#[test]
fn test_dispatch_zero_length_and_window_overflow_rejected() {
    let entries = scenario_entries();
    let view = CapabilityView::from_entries(&entries);
    let mut audit = Audit::new();
    let zero_args = read_args(VALID_FD, GOOD_PTR, 0, Op::Read.arity());
    let over_args = read_args(
        VALID_FD,
        USER_TOP - GOOD_LEN,
        GOOD_LEN + 1,
        Op::Read.arity(),
    );
    let wrap_args = read_args(VALID_FD, GOOD_PTR, u64::MAX, Op::Read.arity());
    assert!(matches!(
        dispatch(&zero_args, TOKEN_LIVE, &view, allow_fd, &mut audit),
        Err(SyscallError::BadLength)
    ));
    assert!(matches!(
        dispatch(&over_args, TOKEN_LIVE, &view, allow_fd, &mut audit),
        Err(SyscallError::BadLength)
    ));
    assert!(matches!(
        dispatch(&wrap_args, TOKEN_LIVE, &view, allow_fd, &mut audit),
        Err(SyscallError::BadLength)
    ));
    assert_eq!(audit.denied_validation(), 3);
}

/// Misaligned buffers and non-page-shaped mappings reject.
// CEP:WHAT: An unaligned buffer pointer and an unaligned mapping address classify as BadAlignment, and a non-page-multiple mapping length as BadLength.
// CEP:WHY: Threat model TM-2 (alignment and shape smuggling): the model's buffer and page contracts must hold before any operation sees the words.
// CEP:STATUS: complete
// CEP:FAILURE: assertion failure aborts the test run.
// CEP:ASSUMES: pointers inside the user window so only the alignment or the page shape differs.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
// CEP:SECURITY: TM-2 malicious caller.
#[test]
fn test_dispatch_unaligned_pointer_rejected() {
    let entries = scenario_entries();
    let view = CapabilityView::from_entries(&entries);
    let mut audit = Audit::new();
    let skew_args = read_args(VALID_FD, UNALIGNED_PTR, GOOD_LEN, Op::Read.arity());
    let skew_map = map_args(UNALIGNED_PTR, MAP_LEN, Op::MapMemory.arity());
    let odd_map = map_args(GOOD_PTR, MAP_LEN_ODD, Op::MapMemory.arity());
    assert!(matches!(
        dispatch(&skew_args, TOKEN_LIVE, &view, allow_fd, &mut audit),
        Err(SyscallError::BadAlignment)
    ));
    assert!(matches!(
        dispatch(&skew_map, TOKEN_LIVE, &view, allow_fd, &mut audit),
        Err(SyscallError::BadAlignment)
    ));
    assert!(matches!(
        dispatch(&odd_map, TOKEN_LIVE, &view, allow_fd, &mut audit),
        Err(SyscallError::BadLength)
    ));
    assert_eq!(
        SyscallError::BadLength.to_string(),
        "length or count is zero, unaligned to pages, or out of range"
    );
}

/// Over-bound and delegate-rejected descriptors reject as FdInvalid.
// CEP:WHAT: A descriptor above the value bound and an in-bound descriptor the delegate rejects both classify as FdInvalid.
// CEP:WHY: Threat model TM-2 (forged descriptors): the bound is checked at the ABI and the packed-generation validity is the integration's delegate (ticket CEP-147).
// CEP:STATUS: complete
// CEP:FAILURE: assertion failure aborts the test run.
// CEP:ASSUMES: buffer words valid so only the descriptor differs.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
// CEP:SECURITY: TM-2 malicious caller.
#[test]
fn test_dispatch_invalid_fd_rejected() {
    let entries = scenario_entries();
    let view = CapabilityView::from_entries(&entries);
    let mut audit = Audit::new();
    let over_args = read_args(FD_VALUE_MAX + 1, GOOD_PTR, GOOD_LEN, Op::Read.arity());
    let denied_args = read_args(VALID_FD, GOOD_PTR, GOOD_LEN, Op::Read.arity());
    assert!(matches!(
        dispatch(&over_args, TOKEN_LIVE, &view, allow_fd, &mut audit),
        Err(SyscallError::FdInvalid)
    ));
    assert!(matches!(
        dispatch(&denied_args, TOKEN_LIVE, &view, reject_fd, &mut audit),
        Err(SyscallError::FdInvalid)
    ));
    assert_eq!(audit.denied_validation(), 2);
    assert_eq!(
        class_of_error(&SyscallError::FdInvalid),
        OutcomeClass::DeniedValidation
    );
}

/// Null, out-of-range, wrong-class, and stale tokens deny at the gate.
// CEP:WHAT: The gate denies the null token, a slot outside the view, a token of the wrong class, and a stale generation, and allows the exact live handle.
// CEP:WHY: Threat model TM-3 (capability forgery): only the exact (class, generation) match passes; every guessable alternative is a typed denial.
// CEP:STATUS: complete
// CEP:FAILURE: assertion failure aborts the test run.
// CEP:ASSUMES: the three-slot scenario view; the wrong-class token is the live Read handle presented for Write.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
// CEP:SECURITY: TM-3 capability forgery.
#[test]
fn test_capability_gate_missing_and_stale_denied() {
    let entries = scenario_entries();
    let view = CapabilityView::from_entries(&entries);
    assert!(matches!(
        check(Op::Read, TOKEN_NONE, &view),
        Err(SyscallError::CapabilityMissing)
    ));
    assert!(matches!(
        check(Op::Read, TOKEN_OUT_OF_RANGE, &view),
        Err(SyscallError::CapabilityMissing)
    ));
    assert!(matches!(
        check(Op::Write, TOKEN_LIVE, &view),
        Err(SyscallError::CapabilityMissing)
    ));
    assert!(matches!(
        check(Op::Read, TOKEN_STALE, &view),
        Err(SyscallError::CapabilityStale)
    ));
    assert!(matches!(check(Op::Read, TOKEN_LIVE, &view), Ok(())));
    assert_eq!(
        class_of_error(&SyscallError::CapabilityStale),
        OutcomeClass::DeniedCapability
    );
}

/// Allowed requests produce the modeled outcomes and audit exactly.
// CEP:WHAT: Valid Read, MapMemory, and Yield requests return their modeled outcome shapes and increment the allowed counter once each.
// CEP:WHY: The one middle scenario pins the allowed path end to end: the outcome echoes the validated words and the audit accounting is exact on success, not only on denial.
// CEP:STATUS: complete
// CEP:FAILURE: assertion failure aborts the test run.
// CEP:ASSUMES: the three-slot scenario view with the three live tokens.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
#[test]
fn test_dispatch_allowed_outcomes_and_audit_allowed() {
    let entries = scenario_entries();
    let view = CapabilityView::from_entries(&entries);
    let mut audit = Audit::new();
    assert!(matches!(
        dispatch(
            &read_args(VALID_FD, GOOD_PTR, GOOD_LEN, Op::Read.arity()),
            TOKEN_LIVE,
            &view,
            allow_fd,
            &mut audit
        ),
        Ok(SyscallOutcome::BytesRead { fd, count }) if fd == VALID_FD as u32 && count == GOOD_LEN
    ));
    assert!(matches!(
        dispatch(
            &map_args(GOOD_PTR, MAP_LEN, Op::MapMemory.arity()),
            TOKEN_MEMMAP,
            &view,
            allow_fd,
            &mut audit
        ),
        Ok(SyscallOutcome::Mapped { addr, len }) if addr == GOOD_PTR && len == MAP_LEN
    ));
    assert!(matches!(
        dispatch(
            &CallerArgs {
                number: NR_YIELD,
                a0: 0,
                a1: 0,
                a2: 0,
                a3: 0,
                word_count: Op::Yield.arity(),
            },
            TOKEN_SCHED,
            &view,
            allow_fd,
            &mut audit
        ),
        Ok(SyscallOutcome::Yielded)
    ));
    assert_eq!(audit.allowed(), ALLOWED_COUNT);
    assert_eq!(audit.denied_validation() + audit.denied_capability(), 0);
}

/// The audit saturates without wrapping and the errno table is stable.
// CEP:WHAT: A saturated counter holds at u32::MAX, a counter two below saturation crosses and holds, and the errno mapping returns the documented constants inside the block.
// CEP:WHY: The audit's saturation policy and the errno ABI block are the two stability contracts (design.md 9.2 audit records, 12.4 ABI versioning; ticket CEP-148) that must not drift.
// CEP:STATUS: complete
// CEP:FAILURE: assertion failure aborts the test run.
// CEP:ASSUMES: seeded counters via Audit::from_counts (the documented seeding path).
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-syscall.
#[test]
fn test_audit_saturation_and_errno_stability() {
    let mut audit = Audit::from_counts(u32::MAX, 0, 0, 0);
    audit.record(OutcomeClass::Allowed);
    assert_eq!(audit.allowed(), u32::MAX);
    let mut rising = Audit::from_counts(u32::MAX - AUDIT_HEADROOM, 0, 0, 0);
    for _round in 0..RECORD_SPAN {
        rising.record(OutcomeClass::Allowed);
    }
    assert_eq!(rising.allowed(), u32::MAX);
    let unknown = SyscallError::UnknownNumber { nr: NR_LAST + 1 };
    assert_eq!(errno_of(&unknown), ERRNO_UNKNOWN_NUMBER);
    assert!(is_civ_errno(ERRNO_BASE) && !is_civ_errno(ERRNO_LIMIT));
}
