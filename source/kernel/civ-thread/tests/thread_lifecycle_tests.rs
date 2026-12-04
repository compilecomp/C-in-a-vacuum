// CEP:FILE: source/kernel/civ-thread/tests/thread_lifecycle_tests.rs
// CEP:WHAT: Lifecycle-half adversarial test suite for the thread manager: backing validation at the capacity boundaries, identifier encoding round-trips, the full legal lifecycle walk with interleaved illegal transitions, cancellation semantics and terminal-state refusals, and reaping with generation-advancing slot reuse.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.3 and threat model TM-3 make illegal transitions, forged encodings, and terminal-state refusals the properties that must be pinned before the kernel trusts the thread lifecycle boundary. Split from the former single tests/thread_tests.rs binary to hold the ATOMIC-FILE line limit (standards 62.5) without dropping a scenario.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_lifecycle_tests output; results recorded in the workspace test run.
// CEP:SECURITY: Scenarios model threat-model TM-3 adversaries: forged identifiers, stale generations, double teardown, illegal lifecycle transitions.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-thread ThreadTable construction and lifecycle, ThreadId encoding, reap and slot reuse
// CEP:TEST-QUOTA: 5 scenarios per change; Kani bounded proofs per src/proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 5 worst-case/adversarial (100%); the happy path is embedded in the lifecycle walk
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-thread --test thread_lifecycle_tests output recorded in the workspace test run

//! Adversarial lifecycle tests for the thread manager.

use civ_thread::{
    BlockReason, RegisterFile, ThreadEntry, ThreadError, ThreadId, ThreadStack, ThreadState,
    ThreadTable, CANCELLED_EXIT_CODE, FRAME_BYTES, GENERATION_MASK, MAX_SLOT_INDEX,
    MAX_TABLE_CAPACITY, SLOT_INDEX_BITS, STACK_PAGE_BYTES, XSAVE_REGION_BYTES,
};

/// Slots used by every small-table scenario.
const SLOTS: usize = 4;
/// A valid stack base: 16-byte aligned, far from the u64 top.
const STACK_BASE: u64 = 0x2000_0000;
/// A valid stack size: one page.
const STACK_SIZE: u64 = STACK_PAGE_BYTES;
/// A voluntary exit code distinct from the reserved cancellation code.
const EXIT_CODE_A: u64 = 0x77;
/// A cpu-token charge.
const TOKENS_A: u64 = 0x1000;
/// A valid owning process id.
const OWNER_A: u64 = 0x1111_0000_0000_0001;
/// A second valid owning process id.
const OWNER_B: u64 = 0x2222_0000_0000_0002;
/// A valid affinity mask: CPUs zero through two.
const AFFINITY_A: u64 = 0b0111;
/// A second valid affinity mask: CPU sixty-three only.
const AFFINITY_B: u64 = 0x8000_0000_0000_0000;
/// An encoding-probe slot index.
const PACKED_SLOT: u16 = 0x1234;
/// An encoding-probe generation within the 48-bit mask.
const PACKED_GENERATION: u64 = 0x2345_6789_ABCD;
/// A capture entry point (RIP): the interrupt-return address stand-in.
const CAPTURE_RIP: u64 = 0x3000_0100;
/// A second capture entry point: the preemption capture differs.
const PREEMPT_RIP: u64 = 0x3000_0240;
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

/// Builds a table over `slots` fresh slots.
// CEP:WHAT: Builds a fresh thread table over a leaked backing store of the requested size.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned table memory while the code under test stays allocation-free. Each integration-test binary carries its own copy because cargo compiles tests/*.rs files as separate crates.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline test execution; runtime cost irrelevant to the kernel image.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_lifecycle_tests suite build; results recorded in the workspace test run.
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
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_lifecycle_tests error-path scenarios.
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
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_lifecycle_tests suite.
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
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_lifecycle_tests suite.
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
// CEP:WHAT: Builds the shared XSAVE-region fill buffer.
// CEP:WHY: Every save scenario needs the caller-provided FPU/SSE bytes; one fill keeps the buffers comparable.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The bytes are inert (the model never interprets them).
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_lifecycle_tests suite.
fn xsave_buffer() -> [u8; XSAVE_REGION_BYTES] {
    [XSAVE_FILL; XSAVE_REGION_BYTES]
}

/// A caller-provided frame buffer, 16-byte aligned (the host stand-in for
/// the port's aligned context-frame storage).
// CEP:WHAT: Builds the shared aligned frame buffer for save scenarios.
// CEP:WHY: The save surface writes into caller-provided memory and models the FXSAVE/XSAVE destination alignment contract, so the test scaffolding must provide genuinely 16-byte-aligned frames exactly like the port's aligned context-frame storage; a plain u8 array carries no alignment guarantee in Rust.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The align(16) representation provides the alignment the model checks.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_lifecycle_tests suite.
#[repr(C, align(16))]
struct AlignedFrame([u8; FRAME_BYTES]);

impl AlignedFrame {
    /// The zeroed frame.
    // CEP:WHAT: Constructs the zeroed aligned frame.
    // CEP:WHY: One constructor keeps every scenario's frame start byte-identical.
    // CEP:STATUS: complete
    // CEP:FAILURE: A failing assertion aborts the cargo test run.
    // CEP:ASSUMES: none.
    // CEP:COST: offline test execution.
    // CEP:EVIDENCE: cargo test -p civ-thread --test thread_lifecycle_tests suite.
    fn zeroed() -> Self {
        Self([0u8; FRAME_BYTES])
    }

    /// The frame as an immutable slice.
    // CEP:WHAT: Borrows the frame bytes immutably.
    // CEP:WHY: Restore reads the frame; one accessor keeps the wrapper's field private.
    // CEP:STATUS: complete
    // CEP:FAILURE: A failing assertion aborts the cargo test run.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-thread --test thread_lifecycle_tests suite.
    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// The frame as a mutable slice.
    // CEP:WHAT: Borrows the frame bytes mutably.
    // CEP:WHY: Save writes the frame; one accessor keeps the wrapper's field private.
    // CEP:STATUS: complete
    // CEP:FAILURE: A failing assertion aborts the cargo test run.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-thread --test thread_lifecycle_tests suite.
    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

/// A caller-provided aligned frame buffer.
// CEP:WHAT: Builds the shared aligned frame buffer for save scenarios.
// CEP:WHY: The save surface writes into caller-provided memory; one zeroed aligned buffer keeps the frame lifecycle single-sourced across scenarios.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The align(16) representation provides the alignment the model checks.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_lifecycle_tests suite.
fn frame_buffer() -> AlignedFrame {
    AlignedFrame::zeroed()
}

/// Tears a thread down through exit, destroy, and reap.
// CEP:WHAT: Applies the full teardown sequence to one thread.
// CEP:WHY: Slot-reuse scenarios need the identical teardown path for every thread; one helper keeps the sequence single-sourced.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The thread is in a non-terminal state.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_lifecycle_tests test_reap_closes_tid_and_reuse.
fn teardown(table: &mut ThreadTable<'_>, tid: ThreadId) {
    table.exit(tid, EXIT_CODE_A).expect("exit");
    table.destroy(tid).expect("destroy");
    table.reap(tid).expect("reap");
}

#[test]
// CEP:ID: CS-c32
// CEP:WHAT: Rejects construction over a zero-length backing store and over the encoding ceiling, and accepts exactly the ceiling-sized backing.
// CEP:WHY: Guards the InvalidArgument classification at both capacity boundaries; a backing store over MAX_TABLE_CAPACITY would silently truncate slot indices in the identifier encoding (standards 66.2 truncation is a defect).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target can allocate two capacity-sized vectors transiently.
// CEP:COST: offline test execution; O(MAX_TABLE_CAPACITY) transient allocation.
// CEP:EVIDENCE: cargo test -p civ-thread test_table_rejects_invalid_backing.
fn test_table_rejects_invalid_backing() {
    let mut empty: [ThreadEntry; 0] = [];
    assert_eq!(
        ThreadTable::new(&mut empty).unwrap_err(),
        ThreadError::InvalidArgument
    );
    let mut oversized: Vec<ThreadEntry> = vec![ThreadEntry::empty(); MAX_TABLE_CAPACITY + 1];
    assert_eq!(
        ThreadTable::new(&mut oversized).unwrap_err(),
        ThreadError::InvalidArgument
    );
    let mut exact: Vec<ThreadEntry> = vec![ThreadEntry::empty(); MAX_TABLE_CAPACITY];
    let table = ThreadTable::new(&mut exact).expect("ceiling-sized backing must be accepted");
    assert_eq!(table.capacity(), MAX_TABLE_CAPACITY as u64);
    assert_eq!(table.allocated_count(), 0);
    assert_eq!(table.allocated_popcount(), 0);
}

#[test]
// CEP:ID: CS-c33
// CEP:WHAT: Verifies the identifier packing round-trip, the encoding ceiling, and that a raw all-ones forgery decodes as the maximal fields.
// CEP:WHY: Pins the slot/generation encoding in one place so forgery resistance has a stable target; the high-bits forgery case shows every u64 is a legal encoding that resolution, not decoding, must reject.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread test_tid_roundtrip_encoding.
fn test_tid_roundtrip_encoding() {
    let tid = ThreadId::pack(PACKED_SLOT, PACKED_GENERATION);
    assert_eq!(tid.slot_index(), PACKED_SLOT);
    assert_eq!(tid.generation(), PACKED_GENERATION);
    assert_eq!(
        tid.as_raw(),
        (PACKED_GENERATION << SLOT_INDEX_BITS) | PACKED_SLOT as u64
    );
    assert_eq!(ThreadId::from_raw(tid.as_raw()), tid);

    let maximal = ThreadId::pack(MAX_SLOT_INDEX, GENERATION_MASK);
    assert_eq!(maximal.slot_index(), MAX_SLOT_INDEX);
    assert_eq!(maximal.generation(), GENERATION_MASK);
    assert_eq!(maximal.as_raw(), u64::MAX);
    let forged = ThreadId::from_raw(u64::MAX);
    assert_eq!(forged.slot_index(), MAX_SLOT_INDEX);
    assert_eq!(forged.generation(), GENERATION_MASK);
    let outcome = ThreadId::pack(0, GENERATION_MASK.wrapping_add(1)).generation();
    assert_eq!(
        outcome, 0,
        "generations beyond the mask are masked at packing"
    );
}

#[test]
// CEP:ID: CS-c36
// CEP:WHAT: Walks the full legal lifecycle (embryo, admit, dispatch, block, wake, dispatch, preempt, dispatch, exit, destroy, reap), refusing every illegal transition attempted along the way and checking the accounting and saved-register-context side effects (the deschedule-refusal before a capture, the restore round-trip, the consumption at dispatch, and the scrub at exit).
// CEP:WHY: design.md 3.3 requires creation, blocking, waking, and destruction semantics as one machine; a full walk with interleaved illegal attempts pins the predicate exactly, and the context observations pin the register-context model's lifecycle discipline (ticket CEP-92) at every edge.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table; the aligned-frame scaffolding provides the modeled 16-byte alignment.
// CEP:COST: offline test execution; O(1) per transition.
// CEP:EVIDENCE: cargo test -p civ-thread test_full_lifecycle_walk; Kani harness proof_thread_state_machine_total.
fn test_full_lifecycle_walk() {
    let mut table = build(SLOTS);
    let tid = table
        .spawn(valid_stack(), OWNER_A, AFFINITY_A)
        .expect("spawn");
    assert!(!table.saved_context(tid).expect("context").is_saved());
    let mut frame = frame_buffer();
    let xsave = xsave_buffer();
    let mut xsave_out = xsave_buffer();
    let capture = capture_file(CAPTURE_RIP);

    // Illegal from Embryo: dispatch, block, destroy.
    assert_eq!(
        table.dispatch(tid).unwrap_err(),
        ThreadError::IllegalTransition
    );
    let outcome = table.block(tid, BlockReason::Mutex).unwrap_err();
    assert_eq!(outcome, ThreadError::IllegalTransition);
    assert_eq!(
        table.destroy(tid).unwrap_err(),
        ThreadError::IllegalTransition
    );
    table.admit(tid).expect("admit");

    // Illegal from Ready: block, wake, re-admit.
    assert_eq!(
        table.block(tid, BlockReason::Io).unwrap_err(),
        ThreadError::IllegalTransition
    );
    assert_eq!(
        table.unblock(tid).unwrap_err(),
        ThreadError::IllegalTransition
    );
    assert_eq!(
        table.admit(tid).unwrap_err(),
        ThreadError::IllegalTransition
    );
    table.dispatch(tid).expect("dispatch");
    table.charge_cpu_tokens(tid, TOKENS_A).expect("charge");
    assert_eq!(table.accounting(tid).expect("accounting"), (TOKENS_A, 0, 0));

    let refused = table.block(tid, BlockReason::Futex).unwrap_err();
    assert_eq!(
        refused,
        ThreadError::ContextMissing,
        "a deschedule without a recorded capture is refused"
    );
    table
        .save_context(tid, &capture, &xsave, frame.as_mut_slice())
        .expect("record the capture");
    table.block(tid, BlockReason::Futex).expect("block");
    let outcome = table.lookup(tid).expect("lookup");
    assert_eq!(
        outcome,
        ThreadState::Blocked {
            reason: BlockReason::Futex
        }
    );
    assert_eq!(table.accounting(tid).expect("accounting"), (TOKENS_A, 1, 0));
    let outcome = table.saved_context(tid).expect("context").is_saved();
    assert!(outcome, "a blocked thread holds a saved context");

    // Illegal from Blocked: dispatch, preempt, re-block.
    assert_eq!(
        table.dispatch(tid).unwrap_err(),
        ThreadError::IllegalTransition
    );
    assert_eq!(
        table.preempt(tid).unwrap_err(),
        ThreadError::IllegalTransition
    );
    let outcome = table.block(tid, BlockReason::Mutex).unwrap_err();
    assert_eq!(outcome, ThreadError::IllegalTransition);
    table.unblock(tid).expect("wake");
    assert_eq!(table.accounting(tid).expect("accounting"), (TOKENS_A, 1, 1));
    let outcome = table.saved_context(tid).expect("context").is_saved();
    assert!(
        outcome,
        "a woken thread keeps its saved context until dispatch"
    );
    let reloaded = table
        .restore_context(tid, frame.as_slice(), &mut xsave_out)
        .expect("restore the blocked capture");
    assert_eq!(reloaded, capture, "the frame restores the exact image");
    assert_eq!(xsave_out, xsave, "the XSAVE region round-trips verbatim");

    table.dispatch(tid).expect("dispatch again");
    let outcome = !table.saved_context(tid).expect("context").is_saved();
    assert!(outcome, "dispatch consumes the saved context");
    let refused = table
        .restore_context(tid, frame.as_slice(), &mut xsave_out)
        .unwrap_err();
    assert_eq!(
        refused,
        ThreadError::ContextMissing,
        "a consumed context never restores"
    );
    let refused = table.preempt(tid).unwrap_err();
    assert_eq!(
        refused,
        ThreadError::ContextMissing,
        "preemption without a fresh capture is refused"
    );
    let preempt_capture = capture_file(PREEMPT_RIP);
    table
        .save_context(tid, &preempt_capture, &xsave, frame.as_mut_slice())
        .expect("record the preemption capture");
    table.preempt(tid).expect("preempt");
    let outcome = table.saved_context(tid).expect("context").is_saved();
    assert!(outcome, "preemption keeps the fresh capture saved");
    table.dispatch(tid).expect("dispatch after preemption");

    table.exit(tid, EXIT_CODE_A).expect("exit");
    assert_eq!(table.exit_code(tid).expect("exit code"), EXIT_CODE_A);
    assert_eq!(
        table.lookup(tid).expect("lookup"),
        ThreadState::Exited { code: EXIT_CODE_A }
    );
    // Exited is terminal: nothing but destroy is legal.
    assert_eq!(
        table.exit(tid, 0).unwrap_err(),
        ThreadError::IllegalTransition
    );
    assert_eq!(
        table.cancel(tid).unwrap_err(),
        ThreadError::IllegalTransition
    );
    assert_eq!(
        table.dispatch(tid).unwrap_err(),
        ThreadError::IllegalTransition
    );
    assert!(!table.saved_context(tid).expect("context").is_saved());

    table.destroy(tid).expect("destroy");
    let outcome = table.stack(tid).unwrap_err();
    assert_eq!(
        outcome,
        ThreadError::StackMissing,
        "a destroyed thread object holds no stack"
    );
    // Reaped is terminal: only reap is legal.
    assert_eq!(
        table.admit(tid).unwrap_err(),
        ThreadError::IllegalTransition
    );
    assert_eq!(
        table.destroy(tid).unwrap_err(),
        ThreadError::IllegalTransition
    );
    assert_eq!(
        table.exit_code(tid).unwrap_err(),
        ThreadError::IllegalTransition,
        "the exit code is discarded at destroy",
    );
    let freed = table.reap(tid).expect("reap");
    assert_eq!(freed, tid.slot_index());
    assert_eq!(table.lookup(tid).unwrap_err(), ThreadError::TidEmpty);
    assert_eq!(table.allocated_count(), 0);
    assert_eq!(table.allocated_popcount(), 0);
}

#[test]
// CEP:ID: CS-c37
// CEP:WHAT: Verifies cancellation from every non-terminal state records the reserved code, that Exited and Reaped refuse with the state unchanged, and that a cancelled thread's saved register context is scrubbed and never restores.
// CEP:WHY: design.md 3.3 thread cancellation; the reserved code and the terminal refusals are the cancellation contract, the snapshot comparisons prove the refusals are transactional, and the context-scrub observation pins the cancellation edge of the register-context discipline (ticket CEP-92).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread test_cancel_semantics_and_refusals.
fn test_cancel_semantics_and_refusals() {
    let mut table = build(SLOTS);

    let embryo = table
        .spawn(valid_stack(), OWNER_A, AFFINITY_A)
        .expect("spawn a");
    table.cancel(embryo).expect("cancel from Embryo");
    let outcome = table.lookup(embryo).expect("lookup");
    assert_eq!(
        outcome,
        ThreadState::Exited {
            code: CANCELLED_EXIT_CODE
        }
    );
    assert_eq!(
        table.exit_code(embryo).expect("exit code"),
        CANCELLED_EXIT_CODE
    );

    let ready = table
        .spawn(valid_stack(), OWNER_B, AFFINITY_A)
        .expect("spawn b");
    table.admit(ready).expect("admit");
    table.cancel(ready).expect("cancel from Ready");

    let running = table
        .spawn(valid_stack(), OWNER_A, AFFINITY_A)
        .expect("spawn c");
    table.admit(running).expect("admit");
    table.dispatch(running).expect("dispatch");
    table.cancel(running).expect("cancel from Running");

    let waiter = table
        .spawn(valid_stack(), OWNER_B, AFFINITY_B)
        .expect("spawn d");
    table.admit(waiter).expect("admit");
    table.dispatch(waiter).expect("dispatch");
    let mut waiter_frame = frame_buffer();
    let waiter_xsave = xsave_buffer();
    let mut waiter_out = xsave_buffer();
    table
        .save_context(
            waiter,
            &capture_file(CAPTURE_RIP),
            &waiter_xsave,
            waiter_frame.as_mut_slice(),
        )
        .expect("record the waiter's capture");
    table.block(waiter, BlockReason::Semaphore).expect("block");
    table.cancel(waiter).expect("cancel from Blocked");
    assert_eq!(
        table.exit_code(waiter).expect("exit code"),
        CANCELLED_EXIT_CODE
    );
    assert!(!table.saved_context(waiter).expect("context").is_saved());
    assert_eq!(
        table
            .restore_context(waiter, waiter_frame.as_slice(), &mut waiter_out)
            .unwrap_err(),
        ThreadError::ContextMissing,
        "a cancelled thread's context never restores"
    );

    // Terminal states refuse cancellation without mutating.
    let state_before = snapshot(&table);
    assert_eq!(
        table.cancel(waiter).unwrap_err(),
        ThreadError::IllegalTransition,
        "cancelling an exited thread must be refused",
    );
    assert_eq!(
        snapshot(&table),
        state_before,
        "refused cancel mutated state"
    );
    table.destroy(waiter).expect("destroy");
    let reaped_state = snapshot(&table);
    assert_eq!(
        table.cancel(waiter).unwrap_err(),
        ThreadError::IllegalTransition,
        "cancelling a destroyed thread must be refused",
    );
    assert_eq!(
        snapshot(&table),
        reaped_state,
        "refused cancel mutated state"
    );

    // A voluntary exit is not overwritten by a later cancellation attempt.
    table.reap(waiter).expect("reap to free a slot");
    let voluntary = table
        .spawn(valid_stack(), OWNER_A, AFFINITY_A)
        .expect("respawn");
    table.exit(voluntary, EXIT_CODE_A).expect("voluntary exit");
    let before_voluntary = snapshot(&table);
    assert_eq!(
        table.cancel(voluntary).unwrap_err(),
        ThreadError::IllegalTransition
    );
    assert_eq!(table.exit_code(voluntary).expect("exit code"), EXIT_CODE_A);
    assert_eq!(snapshot(&table), before_voluntary);
}

#[test]
// CEP:ID: CS-c39
// CEP:WHAT: Verifies reap closes the identifier permanently, reused slots carry the advanced generation, the free list hands out reaped slots in LIFO order, and refilling reports exhaustion.
// CEP:WHY: design.md 3.3 thread destruction and identifier allocator; the generation-advance mechanism must keep outstanding identifiers stale across slot reuse, mirroring the process table's revocation contract.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread test_reap_closes_tid_and_reuse; Kani harness proof_reap_closes_identifier.
fn test_reap_closes_tid_and_reuse() {
    let mut table = build(SLOTS);
    let first = table
        .spawn(valid_stack(), OWNER_A, AFFINITY_A)
        .expect("spawn");
    table.exit(first, EXIT_CODE_A).expect("exit");
    table.destroy(first).expect("destroy");
    let outcome = table.reap(first).expect("reap");
    assert_eq!(outcome, first.slot_index(), "reap must free the exact slot");
    assert!(matches!(table.lookup(first), Err(ThreadError::TidEmpty)));
    assert!(matches!(table.reap(first), Err(ThreadError::TidEmpty)));

    let second = table
        .spawn(valid_stack(), OWNER_B, AFFINITY_B)
        .expect("reuse");
    assert_eq!(second.slot_index(), first.slot_index());
    assert_eq!(second.generation(), first.generation() + 1);
    assert!(matches!(table.lookup(first), Err(ThreadError::StaleTid)));
    assert_eq!(table.lookup(second).expect("live"), ThreadState::Embryo);

    // Fill the remaining slots, then re-test LIFO reuse after two reaps.
    let mut threads = [None; SLOTS];
    threads[0] = Some(second);
    for slot in threads.iter_mut().skip(1) {
        *slot = Some(
            table
                .spawn(valid_stack(), OWNER_A, AFFINITY_A)
                .expect("fill"),
        );
    }
    assert!(matches!(
        table.spawn(valid_stack(), OWNER_A, AFFINITY_A),
        Err(ThreadError::TableFull)
    ));
    let reaped_second = threads[0].expect("thread");
    let reaped_third = threads[1].expect("thread");
    teardown(&mut table, reaped_second);
    teardown(&mut table, reaped_third);
    assert_eq!(table.allocated_count(), 2);

    let first_reused = table
        .spawn(valid_stack(), OWNER_B, AFFINITY_A)
        .expect("reuse most recent");
    let second_reused = table
        .spawn(valid_stack(), OWNER_A, AFFINITY_A)
        .expect("reuse next");
    assert_eq!(first_reused.slot_index(), reaped_third.slot_index());
    assert_eq!(second_reused.slot_index(), reaped_second.slot_index());
    assert!(matches!(
        table.lookup(reaped_second),
        Err(ThreadError::StaleTid)
    ));
    assert!(matches!(
        table.lookup(reaped_third),
        Err(ThreadError::StaleTid)
    ));
    assert!(matches!(
        table.spawn(valid_stack(), OWNER_A, AFFINITY_A),
        Err(ThreadError::TableFull)
    ));
    assert_eq!(table.allocated_count(), table.allocated_popcount());
}
