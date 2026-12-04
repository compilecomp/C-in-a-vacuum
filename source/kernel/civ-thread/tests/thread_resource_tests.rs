// CEP:FILE: source/kernel/civ-thread/tests/thread_resource_tests.rs
// CEP:WHAT: Resource-half adversarial test suite for the thread manager: spawn argument validation and exhaustion, stack validation precedence, forged-identifier fail-closed classification across mutating operations, affinity migration, the bounded TLS model, context-token validity, and cpu-token accounting with stable Display strings.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.3 and threat models TM-2/TM-3 make untrusted stack arguments, forged identifiers, zero affinity masks, and accounting overflow the properties that must be pinned before the kernel trusts the thread resource boundary. Split from the former single tests/thread_tests.rs binary to hold the ATOMIC-FILE line limit (standards 62.5) without dropping a scenario.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_resource_tests output; results recorded in the workspace test run.
// CEP:SECURITY: Scenarios model threat-model TM-2/TM-3 adversaries: forged identifiers, untrusted stack arguments, zero affinity masks, counter overflow.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-thread ThreadTable spawn, ThreadStack validation, affinity, TlsStore bounds, accounting
// CEP:TEST-QUOTA: 5 scenarios per change; Kani bounded proofs per src/proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 5 worst-case/adversarial (100%); the happy path is embedded in the resource walk of test_migration_tls_and_context
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-thread --test thread_resource_tests output recorded in the workspace test run

//! Adversarial resource tests for the thread manager.

use civ_thread::{
    BlockReason, RegisterFile, ThreadEntry, ThreadError, ThreadId, ThreadStack, ThreadState,
    ThreadTable, FRAME_BYTES, MAX_SLOT_INDEX, STACK_ALIGNMENT_BYTES, STACK_PAGE_BYTES,
    XSAVE_REGION_BYTES,
};

/// Slots used by every small-table scenario.
const SLOTS: usize = 4;
/// A valid stack base: 16-byte aligned, far from the u64 top.
const STACK_BASE: u64 = 0x2000_0000;
/// A valid stack size: one page.
const STACK_SIZE: u64 = STACK_PAGE_BYTES;
/// A misaligned stack base: half the alignment off.
const MISALIGNED_BASE: u64 = STACK_BASE + 8;
/// An aligned base whose range cannot be represented.
const OVERFLOW_BASE: u64 = u64::MAX - STACK_ALIGNMENT_BYTES + 1;
/// A valid owning process id.
const OWNER_A: u64 = 0x1111_0000_0000_0001;
/// A second valid owning process id.
const OWNER_B: u64 = 0x2222_0000_0000_0002;
/// A valid affinity mask: CPUs zero through two.
const AFFINITY_A: u64 = 0b0111;
/// A second valid affinity mask: CPU sixty-three only.
const AFFINITY_B: u64 = 0x8000_0000_0000_0000;
/// A voluntary exit code distinct from the reserved cancellation code.
const EXIT_CODE_A: u64 = 0x77;
/// A cpu-token charge.
const TOKENS_A: u64 = 0x1000;
/// A TLS key.
const TLS_KEY_A: u64 = 0xAAAA_0000_0000_0001;
/// A second TLS key.
const TLS_KEY_B: u64 = 0xBBBB_0000_0000_0002;
/// A third TLS key.
const TLS_KEY_C: u64 = 0xCCCC_0000_0000_0003;
/// A fourth TLS key.
const TLS_KEY_D: u64 = 0xDDDD_0000_0000_0004;
/// A fifth TLS key, beyond the model capacity.
const TLS_KEY_E: u64 = 0xEEEE_0000_0000_0005;
/// A TLS value.
const TLS_VALUE_A: u64 = 0x5A5A_5A5A_5A5A_5A5A;
/// A second TLS value.
const TLS_VALUE_B: u64 = 0xC3C3_C3C3_C3C3_C3C3;
/// A slot index just outside a SLOTS-sized table.
const JUST_OUT_OF_RANGE: u16 = SLOTS as u16;
/// An unallocated slot index inside a SLOTS-sized table.
const EMPTY_SLOT_INDEX: u16 = 1;
/// A capture entry point (RIP): the interrupt-return address stand-in.
const CAPTURE_RIP: u64 = 0x3000_0100;
/// A capture stack top (RSP).
const CAPTURE_RSP: u64 = 0x2000_1000;
/// A captured frame pointer (RBP).
const CAPTURE_RBP: u64 = 0x1100;
/// A captured base register (RBX).
const CAPTURE_RBX: u64 = 0x2200;
/// A captured callee-saved register twelve (R12).
const CAPTURE_R12: u64 = 0x1212;
/// A captured callee-saved register thirteen (R13).
const CAPTURE_R13: u64 = 0x1313;
/// A captured callee-saved register fourteen (R14).
const CAPTURE_R14: u64 = 0x1414;
/// A captured callee-saved register fifteen (R15).
const CAPTURE_R15: u64 = 0x1515;
/// A captured accumulator (RAX).
const CAPTURE_RAX: u64 = 0xAA00;
/// A captured counter register (RCX).
const CAPTURE_RCX: u64 = 0xCC00;
/// A captured data register (RDX).
const CAPTURE_RDX: u64 = 0xDD00;
/// A captured source index (RSI).
const CAPTURE_RSI: u64 = 0xEE00;
/// A captured destination index (RDI).
const CAPTURE_RDI: u64 = 0xFF00;
/// A captured flags word: bit 1 fixed one and bit 9 IF (module bit map).
const CAPTURE_RFLAGS: u64 = 0x202;
/// The XSAVE-region fill byte for test captures (never interpreted).
const XSAVE_FILL: u8 = 0x5A;
/// A second XSAVE fill byte, distinct from the first.
const XSAVE_FILL_B: u8 = 0xC3;

/// Builds a table over `slots` fresh slots.
// CEP:WHAT: Builds a fresh thread table over a leaked backing store of the requested size.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned table memory while the code under test stays allocation-free. Each integration-test binary carries its own copy because cargo compiles tests/*.rs files as separate crates.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline test execution; runtime cost irrelevant to the kernel image.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_resource_tests suite build; results recorded in the workspace test run.
fn build(slots: usize) -> ThreadTable<'static> {
    let backing: &'static mut [ThreadEntry] =
        Box::leak(vec![ThreadEntry::empty(); slots].into_boxed_slice());
    ThreadTable::new(backing).expect("test configuration must be structurally valid")
}

/// Owned snapshot of the complete table state for transactionality asserts.
// CEP:WHAT: Copies the state witness into an owned snapshot for later comparison.
// CEP:WHY: The state witness borrows the table, but the transactionality property must compare state across a mutation; an owned copy (test-side allocation only) holds the before-state while the table is mutably borrowed.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-side allocation only.
// CEP:COST: O(capacity) per snapshot; test-side only.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_resource_tests error-path scenarios.
fn snapshot(table: &ThreadTable<'_>) -> (u64, Option<u16>, Vec<ThreadEntry>) {
    let (allocated, free_head, slots) = table.state();
    (allocated, free_head, slots.to_vec())
}

/// A valid stack value for spawn scenarios.
// CEP:WHAT: Builds the shared valid stack metadata.
// CEP:WHY: One scaffolding constructor keeps every scenario on the same validated arguments.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: STACK_BASE and STACK_SIZE satisfy every invariant.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_resource_tests suite.
fn valid_stack() -> ThreadStack {
    ThreadStack::new(STACK_BASE, STACK_SIZE).expect("test stack must be valid")
}

/// A capture register image (the port's interrupt-entry stand-in).
// CEP:WHAT: Builds the shared capture register image from the named constants.
// CEP:WHY: The deschedule edges require a recorded capture, so every block and preempt scenario needs one image built the same way; the constants keep each register's value named (MAGIC-NUMBER discipline).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The values are arbitrary legal register images (no interpretation, src/context.rs).
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_resource_tests suite.
fn capture_file(rip: u64) -> RegisterFile {
    RegisterFile::new(
        rip,
        CAPTURE_RSP,
        CAPTURE_RBP,
        CAPTURE_RBX,
        CAPTURE_R12,
        CAPTURE_R13,
        CAPTURE_R14,
        CAPTURE_R15,
        CAPTURE_RAX,
        CAPTURE_RCX,
        CAPTURE_RDX,
        CAPTURE_RSI,
        CAPTURE_RDI,
        CAPTURE_RFLAGS,
    )
}

/// A capture XSAVE region (the port's XSAVE stand-in, never interpreted).
// CEP:WHAT: Builds an XSAVE-region buffer filled with one byte.
// CEP:WHY: Save scenarios need caller-provided FPU/SSE bytes; the fill byte parameter keeps the two distinct buffers comparable.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The bytes are inert (the model never interprets them).
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_resource_tests suite.
fn xsave_fill(fill: u8) -> [u8; XSAVE_REGION_BYTES] {
    [fill; XSAVE_REGION_BYTES]
}

/// A caller-provided frame buffer, 16-byte aligned (the host stand-in for
/// the port's aligned context-frame storage).
// CEP:WHAT: Builds the shared aligned frame buffer for save scenarios.
// CEP:WHY: The save surface models the FXSAVE/XSAVE destination alignment contract, so the test scaffolding must provide genuinely 16-byte-aligned frames exactly like the port's aligned context-frame storage; a plain u8 array carries no alignment guarantee in Rust.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The align(16) representation provides the alignment the model checks.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_resource_tests suite.
#[repr(C, align(16))]
struct AlignedFrame([u8; FRAME_BYTES]);

impl AlignedFrame {
    /// The frame as a mutable slice.
    // CEP:WHAT: Borrows the frame bytes mutably.
    // CEP:WHY: Save writes the frame; one accessor keeps the wrapper's field private.
    // CEP:STATUS: complete
    // CEP:FAILURE: A failing assertion aborts the cargo test run.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-thread --test thread_resource_tests suite.
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// The frame as an immutable slice.
    // CEP:WHAT: Borrows the frame bytes immutably.
    // CEP:WHY: Restore reads the frame; one accessor keeps the wrapper's field private.
    // CEP:STATUS: complete
    // CEP:FAILURE: A failing assertion aborts the cargo test run.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-thread --test thread_resource_tests suite.
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

/// A caller-provided aligned frame buffer.
// CEP:WHAT: Builds the shared zeroed aligned frame buffer.
// CEP:WHY: One zeroed aligned buffer keeps the frame lifecycle single-sourced across scenarios.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The align(16) representation provides the alignment the model checks.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_resource_tests suite.
fn frame_buffer() -> AlignedFrame {
    AlignedFrame([0u8; FRAME_BYTES])
}

/// True when the result is exactly a forged-identifier classification.
// CEP:WHAT: Classifies a result as one of the three identifier failure variants.
// CEP:WHY: The forged-identifier matrix pushes five operations per identifier through the identical classification; one predicate keeps the five assertions one line each.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The result comes from a table operation on a forged identifier.
// CEP:COST: O(1); three variant comparisons.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_resource_tests test_forged_tids_fail_closed.
fn classified<T>(result: Result<T, ThreadError>) -> bool {
    matches!(
        result,
        Err(ThreadError::InvalidTid) | Err(ThreadError::TidEmpty) | Err(ThreadError::StaleTid)
    )
}

#[test]
// CEP:ID: CS-c34
// CEP:WHAT: Verifies spawn validates the owner and affinity, records the stack, owner, affinity, and Embryo state exactly, reports exhaustion, and leaves state unchanged on a refused spawn.
// CEP:WHY: Content-checking creation scenario for the thread-object contract; zero owner and zero affinity are the silent-defect refusals (standards 66.1) and TableFull is the capacity bound (design.md 3.3 identifier allocator).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread test_spawn_validates_arguments.
fn test_spawn_validates_arguments() {
    let mut table = build(SLOTS);
    let outcome = table.spawn(valid_stack(), 0, AFFINITY_A).unwrap_err();
    assert_eq!(outcome, ThreadError::InvalidArgument);
    let outcome = table.spawn(valid_stack(), OWNER_A, 0).unwrap_err();
    assert_eq!(
        outcome,
        ThreadError::InvalidArgument,
        "a zero affinity mask must be refused"
    );
    let tid = table
        .spawn(valid_stack(), OWNER_A, AFFINITY_A)
        .expect("spawn");
    assert_eq!(table.lookup(tid).expect("lookup"), ThreadState::Embryo);
    assert_eq!(table.owner(tid).expect("owner"), OWNER_A);
    assert_eq!(table.affinity(tid).expect("affinity"), AFFINITY_A);
    let stack = table.stack(tid).expect("stack");
    assert_eq!(stack.base(), STACK_BASE);
    assert_eq!(stack.size(), STACK_SIZE);
    assert_eq!(stack.top(), STACK_BASE + STACK_SIZE);
    assert_eq!(table.allocated_count(), 1);
    assert_eq!(table.allocated_popcount(), 1);

    for index in 1..SLOTS {
        let extra = table
            .spawn(valid_stack(), OWNER_B, AFFINITY_A)
            .expect("fill");
        assert_eq!(extra.slot_index() as usize, index);
    }
    let state_before = snapshot(&table);
    let outcome = table.spawn(valid_stack(), OWNER_A, AFFINITY_A).unwrap_err();
    assert_eq!(
        outcome,
        ThreadError::TableFull,
        "a full table must report exhaustion"
    );
    assert_eq!(
        snapshot(&table),
        state_before,
        "refused spawn mutated state"
    );
}

#[test]
// CEP:ID: CS-c35
// CEP:WHAT: Verifies stack validation rejects a misaligned base, a zero size, a non-page-multiple size, and an unrepresentable range, with the exact typed classification and precedence.
// CEP:WHY: design.md 3.3 thread stack fail-closed validation over untrusted arguments (threat model TM-2); the precedence assertions pin the classification order so no argument pair can produce a wrong or missing error.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the x86-64 baseline alignment and page constants.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread test_stack_validation_rejects_bad_args; Kani harness proof_stack_validation_total.
fn test_stack_validation_rejects_bad_args() {
    let outcome = ThreadStack::new(MISALIGNED_BASE, STACK_PAGE_BYTES).unwrap_err();
    assert_eq!(outcome, ThreadError::StackMisaligned);
    let outcome = ThreadStack::new(MISALIGNED_BASE, 0).unwrap_err();
    assert_eq!(
        outcome,
        ThreadError::StackMisaligned,
        "alignment is classified before size"
    );
    assert_eq!(
        ThreadStack::new(STACK_BASE, 0).unwrap_err(),
        ThreadError::StackSizeInvalid
    );
    let outcome = ThreadStack::new(STACK_BASE, STACK_PAGE_BYTES - 1).unwrap_err();
    assert_eq!(outcome, ThreadError::StackSizeInvalid);
    let outcome = ThreadStack::new(OVERFLOW_BASE, STACK_PAGE_BYTES).unwrap_err();
    assert_eq!(outcome, ThreadError::StackOverflow);
    let zero_base = ThreadStack::new(0, STACK_PAGE_BYTES).expect("a zero base is aligned");
    assert_eq!(zero_base.base(), 0);
    assert_eq!(zero_base.top(), STACK_PAGE_BYTES);
    let maximal = ThreadStack::new(OVERFLOW_BASE - STACK_PAGE_BYTES, STACK_PAGE_BYTES)
        .expect("the highest representable range is accepted");
    assert_eq!(maximal.top(), OVERFLOW_BASE);
}

#[test]
// CEP:ID: CS-c38
// CEP:WHAT: Verifies forged identifiers (out-of-range index, stale generation, empty slot, high-bits forgery) fail closed with typed classifications across lookup and mutating operations, with byte-identical state.
// CEP:WHY: Threat model TM-3 treats identifiers as untrusted u64 values; the thread boundary must inherit the fail-closed classification discipline of the process table, and the snapshot comparisons prove forged operations are transactional.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table with one live thread.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread test_forged_tids_fail_closed; Kani harness proof_identifier_resolution_fails_closed.
fn test_forged_tids_fail_closed() {
    let mut table = build(SLOTS);
    let live = table
        .spawn(valid_stack(), OWNER_A, AFFINITY_A)
        .expect("spawn");
    let forged = [
        ThreadId::from_raw(u64::MAX),
        ThreadId::pack(JUST_OUT_OF_RANGE, 0),
        ThreadId::pack(MAX_SLOT_INDEX, live.generation()),
        ThreadId::pack(live.slot_index(), live.generation().wrapping_add(1)),
        ThreadId::pack(live.slot_index(), live.generation().wrapping_sub(1)),
        ThreadId::pack(EMPTY_SLOT_INDEX, 0),
    ];
    for tid in forged {
        let state_before = snapshot(&table);
        assert!(
            classified(table.lookup(tid)),
            "forged identifiers must fail closed on lookup"
        );
        let outcome = classified(table.block(tid, BlockReason::Mutex));
        assert!(outcome, "forged identifiers must not block");
        assert!(
            classified(table.cancel(tid)),
            "forged identifiers must not cancel"
        );
        let outcome = classified(table.set_affinity(tid, AFFINITY_B));
        assert!(outcome, "forged identifiers must not migrate");
        let outcome = classified(table.tls_set(tid, TLS_KEY_A, TLS_VALUE_A));
        assert!(outcome, "forged identifiers must not write TLS");
        assert_eq!(snapshot(&table), state_before, "state mutated on Err");
    }
    assert_eq!(
        table.lookup(live).expect("live thread"),
        ThreadState::Embryo
    );
    assert_eq!(table.allocated_count(), 1);
}

#[test]
// CEP:ID: CS-c40
// CEP:WHAT: Verifies affinity migration and its refusals, the bounded TLS model's exact round-trip, replacement, exhaustion, and removal, the context token's validity across the lifecycle, and terminal-state refusals for TLS writes and migration.
// CEP:WHY: design.md 3.3 thread migration and thread-local storage; a zero mask or a dead-thread write must be a typed refusal, and the context-token observations pin the register-context model's validity contract.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread test_migration_tls_and_context; Kani harness proof_tls_bounded_and_exact.
fn test_migration_tls_and_context() {
    let mut table = build(SLOTS);
    let tid = table
        .spawn(valid_stack(), OWNER_A, AFFINITY_A)
        .expect("spawn");

    table.set_affinity(tid, AFFINITY_B).expect("migrate");
    assert_eq!(table.affinity(tid).expect("affinity"), AFFINITY_B);
    let migrated = snapshot(&table);
    let outcome = table.set_affinity(tid, 0).unwrap_err();
    assert_eq!(
        outcome,
        ThreadError::InvalidArgument,
        "a zero affinity mask must be refused"
    );
    assert_eq!(
        snapshot(&table),
        migrated,
        "refused migration mutated state"
    );

    table.tls_set(tid, TLS_KEY_A, TLS_VALUE_A).expect("tls set");
    assert_eq!(table.tls_get(tid, TLS_KEY_A).expect("tls get"), TLS_VALUE_A);
    table
        .tls_set(tid, TLS_KEY_A, TLS_VALUE_B)
        .expect("tls replace");
    let outcome = table.tls_get(tid, TLS_KEY_A).expect("tls get");
    assert_eq!(outcome, TLS_VALUE_B, "replacement must overwrite in place");
    assert_eq!(
        table.tls_get(tid, TLS_KEY_B).unwrap_err(),
        ThreadError::TlsKeyAbsent
    );

    table.tls_set(tid, TLS_KEY_B, TLS_VALUE_A).expect("fill b");
    table.tls_set(tid, TLS_KEY_C, TLS_VALUE_B).expect("fill c");
    table.tls_set(tid, TLS_KEY_D, TLS_VALUE_A).expect("fill d");
    let full_state = snapshot(&table);
    assert_eq!(
        table.tls_set(tid, TLS_KEY_E, TLS_VALUE_A).unwrap_err(),
        ThreadError::TlsFull,
        "the fifth distinct key must exceed the model capacity",
    );
    assert_eq!(
        snapshot(&table),
        full_state,
        "refused TLS write mutated state"
    );
    assert_eq!(
        table.tls_get(tid, TLS_KEY_E).unwrap_err(),
        ThreadError::TlsKeyAbsent
    );
    assert!(table.tls_remove(tid, TLS_KEY_B).expect("tls remove"));
    assert_eq!(
        table.tls_get(tid, TLS_KEY_B).unwrap_err(),
        ThreadError::TlsKeyAbsent
    );
    let outcome = !table.tls_remove(tid, TLS_KEY_B).expect("tls remove again");
    assert!(outcome, "removing an absent key reports false");
    table
        .tls_set(tid, TLS_KEY_E, TLS_VALUE_A)
        .expect("reuse freed slot");
    assert_eq!(table.tls_get(tid, TLS_KEY_E).expect("tls get"), TLS_VALUE_A);

    // The register-context model across the lifecycle edges (ticket CEP-92).
    assert!(!table.saved_context(tid).expect("context").is_saved());
    table.admit(tid).expect("admit");
    table.dispatch(tid).expect("dispatch");
    assert!(!table.saved_context(tid).expect("context").is_saved());
    let capture = capture_file(CAPTURE_RIP);
    let xsave = xsave_fill(XSAVE_FILL);
    let mut xsave_out = xsave_fill(XSAVE_FILL_B);
    let mut frame = frame_buffer();
    let generation = table
        .save_context(tid, &capture, &xsave, frame.as_mut_slice())
        .expect("record the capture");
    let record = table.saved_context(tid).expect("context");
    assert!(record.is_saved(), "a recorded capture is a saved context");
    assert_eq!(record.generation(), generation);
    assert_eq!(record.registers(), capture, "the slot records the image");
    table.block(tid, BlockReason::Io).expect("block");
    assert!(table.saved_context(tid).expect("context").is_saved());
    let reloaded = table
        .restore_context(tid, frame.as_slice(), &mut xsave_out)
        .expect("restore");
    assert_eq!(reloaded, capture, "the frame restores the exact image");
    assert_eq!(xsave_out, xsave, "the XSAVE region round-trips verbatim");
    table.unblock(tid).expect("wake");
    table.dispatch(tid).expect("dispatch");
    assert!(!table.saved_context(tid).expect("context").is_saved());

    // Terminal states refuse migration and TLS writes.
    table.exit(tid, EXIT_CODE_A).expect("exit");
    let exited_state = snapshot(&table);
    let outcome = table.set_affinity(tid, AFFINITY_A).unwrap_err();
    assert_eq!(
        outcome,
        ThreadError::IllegalTransition,
        "an exited thread cannot be migrated"
    );
    let outcome = table.tls_set(tid, TLS_KEY_A, TLS_VALUE_A).unwrap_err();
    assert_eq!(
        outcome,
        ThreadError::IllegalTransition,
        "an exited thread accepts no new TLS"
    );
    assert_eq!(snapshot(&table), exited_state);
    table.destroy(tid).expect("destroy");
    let outcome = table.stack(tid).unwrap_err();
    assert_eq!(
        outcome,
        ThreadError::StackMissing,
        "destruction scrubs the stack"
    );
    let outcome = table.tls_get(tid, TLS_KEY_A).unwrap_err();
    assert_eq!(
        outcome,
        ThreadError::TlsKeyAbsent,
        "destruction scrubs the TLS"
    );
    assert!(!table.saved_context(tid).expect("context").is_saved());
    let outcome = table.accounting(tid).expect("accounting");
    assert_eq!(outcome, (0, 0, 0), "destruction scrubs the accounting");
}

#[test]
// CEP:ID: CS-c41
// CEP:WHAT: Verifies cpu-token charging is Running-only and checked (overflow refused with the counter unchanged), the block/wake counters accumulate, the counter and popcount witnesses agree, and every error, state, and reason Display string is stable.
// CEP:WHY: design.md 3.3 thread accounting and standards 25.3.1 diagnostics; the checked-add refusal and the two-source counter witness make counter drift detectable corruption rather than silent failure (standards 66.1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread test_accounting_and_error_display.
fn test_accounting_and_error_display() {
    let mut table = build(SLOTS);
    let tid = table
        .spawn(valid_stack(), OWNER_A, AFFINITY_A)
        .expect("spawn");
    let outcome = table.charge_cpu_tokens(tid, TOKENS_A).unwrap_err();
    assert_eq!(
        outcome,
        ThreadError::IllegalTransition,
        "an embryo consumes no CPU"
    );
    table.admit(tid).expect("admit");
    let outcome = table.charge_cpu_tokens(tid, TOKENS_A).unwrap_err();
    assert_eq!(
        outcome,
        ThreadError::IllegalTransition,
        "a ready thread consumes no CPU"
    );
    table.dispatch(tid).expect("dispatch");
    table.charge_cpu_tokens(tid, TOKENS_A).expect("charge");
    assert_eq!(table.accounting(tid).expect("accounting"), (TOKENS_A, 0, 0));

    table
        .charge_cpu_tokens(tid, u64::MAX - TOKENS_A)
        .expect("charge to the ceiling");
    let ceiling = snapshot(&table);
    assert_eq!(
        table.charge_cpu_tokens(tid, 1).unwrap_err(),
        ThreadError::AccountingOverflow,
        "the checked add must refuse overflow",
    );
    assert_eq!(snapshot(&table), ceiling, "refused charge mutated state");
    let outcome = table.accounting(tid).expect("accounting");
    assert_eq!(
        outcome,
        (u64::MAX, 0, 0),
        "the counter must hold the exact ceiling"
    );

    table
        .save_context(
            tid,
            &capture_file(CAPTURE_RIP),
            &xsave_fill(XSAVE_FILL),
            frame_buffer().as_mut_slice(),
        )
        .expect("record the first capture");
    table.block(tid, BlockReason::WaitQueue).expect("block");
    let outcome = table.charge_cpu_tokens(tid, TOKENS_A).unwrap_err();
    assert_eq!(
        outcome,
        ThreadError::IllegalTransition,
        "a blocked thread consumes no CPU"
    );
    table.unblock(tid).expect("wake");
    table.dispatch(tid).expect("dispatch");
    table
        .save_context(
            tid,
            &capture_file(CAPTURE_RIP),
            &xsave_fill(XSAVE_FILL),
            frame_buffer().as_mut_slice(),
        )
        .expect("record the second capture");
    table.block(tid, BlockReason::CondVar).expect("block");
    table.unblock(tid).expect("wake");
    let outcome = table.accounting(tid).expect("accounting");
    assert_eq!(
        outcome,
        (u64::MAX, 2, 2),
        "block and wake counts accumulate"
    );
    assert_eq!(table.allocated_count(), table.allocated_popcount());

    let messages = [
        (
            ThreadError::InvalidArgument,
            "invalid argument to thread table",
        ),
        (
            ThreadError::StackMisaligned,
            "thread stack base is not 16-byte aligned",
        ),
        (
            ThreadError::StackSizeInvalid,
            "thread stack size is zero or not page-multiple",
        ),
        (
            ThreadError::StackOverflow,
            "thread stack base plus size overflows u64",
        ),
        (ThreadError::StackMissing, "thread object holds no stack"),
        (ThreadError::TableFull, "thread table has no free slot"),
        (
            ThreadError::InvalidTid,
            "thread id slot index outside table",
        ),
        (ThreadError::TidEmpty, "thread id slot is not allocated"),
        (
            ThreadError::StaleTid,
            "stale thread id (generation mismatch)",
        ),
        (
            ThreadError::IllegalTransition,
            "requested transition is illegal from current state",
        ),
        (ThreadError::TlsFull, "thread-local storage array is full"),
        (ThreadError::TlsKeyAbsent, "thread-local key is not present"),
        (
            ThreadError::AccountingOverflow,
            "accounting counter arithmetic overflow",
        ),
    ];
    for (error, message) in messages {
        assert_eq!(error.to_string(), message);
    }
    let names = [
        (ThreadState::Embryo, "embryo"),
        (ThreadState::Ready, "ready"),
        (ThreadState::Running, "running"),
        (
            ThreadState::Blocked {
                reason: BlockReason::Mutex,
            },
            "blocked",
        ),
        (ThreadState::Exited { code: 0 }, "exited"),
        (ThreadState::Reaped, "reaped"),
    ];
    for (state, name) in names {
        assert_eq!(state.to_string(), name);
    }
    let reasons = [
        (BlockReason::WaitQueue, "wait-queue"),
        (BlockReason::Mutex, "mutex"),
        (BlockReason::CondVar, "condvar"),
        (BlockReason::Semaphore, "semaphore"),
        (BlockReason::Io, "io"),
        (BlockReason::Futex, "futex"),
        (BlockReason::Other, "other"),
    ];
    for (reason, name) in reasons {
        assert_eq!(reason.to_string(), name);
    }
}
