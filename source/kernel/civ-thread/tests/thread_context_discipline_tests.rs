// CEP:FILE: source/kernel/civ-thread/tests/thread_context_discipline_tests.rs
// CEP:WHAT: Adversarial regression matrices for the register-context model's discipline surfaces (ticket CEP-92): the lifecycle context discipline (the deschedule-refusal before a capture, the makecontext initial-image flow, the signal-delivery re-capture, the consumption at dispatch, and the scrub at exit and destroy), the foreign-and-stale frame immunity of the validity-generational discipline, and the register-file read surface's per-selector injectivity.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.3/3.1 and threat models TM-2/TM-3 make deschedules without a recorded capture, wrong-hand-off frames (a stale frame, another thread's frame, or garbage), and register-selector aliasing the properties that must be pinned before the kernel port trusts the context discipline. Split from tests/thread_context_tests.rs to hold the ATOMIC-FILE line limit (standards 62.5) without dropping a scenario.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test; the aligned-frame scaffolding provides the modeled 16-byte frame alignment.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_discipline_tests output; recorded in the workspace test run.
// CEP:SECURITY: Scenarios model threat-model TM-2/TM-3 adversaries: foreign and stale frames, guessed generations, and register-selector aliasing.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-thread ThreadTable save_context/restore_context/saved_context lifecycle discipline, RegisterFile
// CEP:TEST-QUOTA: 3 matrix suites (CS-c154 through CS-c156)
// CEP:TEST-DISTRIBUTION: 3 adversarial suites (100%): lifecycle discipline, foreign/stale frame immunity, register read surface; the happy path is asserted only as the baseline of each matrix
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-thread --test thread_context_discipline_tests output recorded in the workspace test run

//! Adversarial discipline matrices for the register-context model.

use civ_thread::{
    BlockReason, GeneralRegister, RegisterFile, ThreadEntry, ThreadError, ThreadStack, ThreadTable,
    FRAME_BYTES, XSAVE_REGION_BYTES,
};

/// Slots used by every small-table scenario.
const SLOTS: usize = 4;
/// A valid stack base: 16-byte aligned, far from the u64 top.
const STACK_BASE: u64 = 0x2000_0000;
/// A valid stack size: one page.
const STACK_SIZE: u64 = 4096;
/// A valid owning process id.
const OWNER_A: u64 = 0x1111_0000_0000_0001;
/// A second valid owning process id.
const OWNER_B: u64 = 0x2222_0000_0000_0002;
/// A valid affinity mask: CPUs zero through two.
const AFFINITY_A: u64 = 0b0111;
/// A capture entry point (RIP): the interrupt-return address stand-in.
const CAPTURE_RIP: u64 = 0x3000_0100;
/// A second capture entry point: a distinct preemption capture.
const PREEMPT_RIP: u64 = 0x3000_0240;
/// A third capture entry point: the initial-image stand-in.
const INITIAL_RIP: u64 = 0x3000_0480;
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
/// The first XSAVE-region fill byte (never interpreted).
const XSAVE_FILL_A: u8 = 0x5A;
/// A second XSAVE-region fill byte.
const XSAVE_FILL_B: u8 = 0xC3;
/// One word's bytes.
const WORD_BYTES: usize = 8;

/// Builds a table over `slots` fresh slots.
// CEP:WHAT: Builds a fresh thread table over a leaked backing store of the requested size.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned table memory while the code under test stays allocation-free. Each integration-test binary carries its own copy because cargo compiles tests/*.rs files as separate crates.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline test execution; runtime cost irrelevant to the kernel image.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_discipline_tests suite build.
fn build(slots: usize) -> ThreadTable<'static> {
    let backing: &'static mut [ThreadEntry] =
        Box::leak(vec![ThreadEntry::empty(); slots].into_boxed_slice());
    ThreadTable::new(backing).expect("test configuration must be structurally valid")
}

/// A valid stack value for spawn scenarios.
// CEP:WHAT: Builds the shared valid stack metadata.
// CEP:WHY: One scaffolding constructor keeps every scenario on the same validated arguments.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: STACK_BASE and STACK_SIZE satisfy every invariant.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_discipline_tests suite.
fn valid_stack() -> ThreadStack {
    ThreadStack::new(STACK_BASE, STACK_SIZE).expect("test stack must be valid")
}

/// A capture register image built from the named constants.
// CEP:WHAT: Builds a capture register image with the given RIP and RSP.
// CEP:WHY: The matrices need distinct images (deschedule, preemption, initial) built the same way; the constants keep each register's value named (MAGIC-NUMBER discipline).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The values are arbitrary legal register images (no interpretation, src/context.rs).
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_discipline_tests suite.
fn capture_file(rip: u64, rsp: u64) -> RegisterFile {
    RegisterFile::new(
        rip,
        rsp,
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

/// An XSAVE-region buffer filled with one byte.
// CEP:WHAT: Builds an XSAVE-region buffer with the given fill.
// CEP:WHY: Distinct fills make the region's byte-identity observable in both directions.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The bytes are inert (the model never interprets them).
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_discipline_tests suite.
fn xsave_fill(fill: u8) -> [u8; XSAVE_REGION_BYTES] {
    [fill; XSAVE_REGION_BYTES]
}

/// A 16-byte-aligned frame wrapper (the port's aligned frame storage stand-in).
// CEP:WHAT: The aligned frame buffer type.
// CEP:WHY: The model checks the FXSAVE/XSAVE destination alignment contract at the frame; the wrapper provides genuinely 16-byte-aligned frames exactly like the port's aligned context-frame storage, which a plain u8 array cannot guarantee.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The align(16) representation provides the alignment the model checks.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_discipline_tests suite.
#[repr(C, align(16))]
struct AlignedFrame([u8; FRAME_BYTES]);

/// The zeroed aligned frame.
// CEP:WHAT: Constructs the zeroed aligned frame.
// CEP:WHY: One constructor keeps every scenario's frame start byte-identical.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: none.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_discipline_tests suite.
fn frame_buffer() -> AlignedFrame {
    AlignedFrame([0u8; FRAME_BYTES])
}

/// Writes one little-endian frame word at the given byte offset.
// CEP:WHAT: Overwrites one frame word for corruption scenarios.
// CEP:WHY: The generation-guessing scenarios mutate exactly one word of an otherwise-valid frame.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The offset is word-aligned and inside the frame.
// CEP:COST: O(WORD_BYTES).
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_discipline_tests corruption scenarios.
fn set_frame_word(frame: &mut [u8], offset: usize, value: u64) {
    frame[offset..offset + WORD_BYTES].copy_from_slice(&value.to_le_bytes());
}

#[test]
// CEP:ID: CS-c154
// CEP:WHAT: Verifies the lifecycle context discipline: a fresh thread holds no saved context, the deschedule edges refuse ContextMissing until a capture is recorded, the preempt and block paths keep the context saved through Ready and Blocked, dispatch consumes it, a re-capture on a Blocked thread (the signal-delivery pattern) advances the generation and makes the earlier frame stale, an Embryo thread accepts the initial-image capture and restores it at dispatch, and exit and destroy scrub the record.
// CEP:WHY: The discipline is the model's descheduling contract (design.md 3.3 and ticket CEP-92): every descheduled thread must hold its saved registers and no running or dead thread may, so the missing-context refusals and the consumption and scrub edges are pinned across the whole lifecycle.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table.
// CEP:COST: offline test execution; O(1) per edge.
// CEP:EVIDENCE: cargo test -p civ-thread test_context_lifecycle_discipline; Kani harness CS-b66.
fn test_context_lifecycle_discipline() {
    let mut table = build(SLOTS);
    let tid = table
        .spawn(valid_stack(), OWNER_A, AFFINITY_A)
        .expect("spawn");
    let fresh_record = table.saved_context(tid).expect("context");
    assert!(!fresh_record.is_saved(), "a fresh thread holds no context");
    assert_eq!(fresh_record.generation(), 0);

    // The initial-image capture on an Embryo thread (the makecontext flow).
    let initial = capture_file(INITIAL_RIP, CAPTURE_RSP);
    let xsave = xsave_fill(XSAVE_FILL_A);
    let mut frame = frame_buffer();
    let mut xsave_out = xsave_fill(XSAVE_FILL_B);
    let initial_generation = table
        .save_context(tid, &initial, &xsave, &mut frame.0)
        .expect("the initial image installs on an Embryo thread");
    table.admit(tid).expect("admit");
    let restored = table
        .restore_context(tid, &frame.0, &mut xsave_out)
        .expect("the initial image restores before the first dispatch");
    assert_eq!(restored, initial);
    table.dispatch(tid).expect("first dispatch");
    assert!(!table.saved_context(tid).expect("context").is_saved());

    // The deschedule edges refuse until a capture is recorded.
    assert_eq!(table.preempt(tid).unwrap_err(), ThreadError::ContextMissing);
    assert_eq!(
        table.block(tid, BlockReason::Mutex).unwrap_err(),
        ThreadError::ContextMissing
    );

    // The block path: capture, block, wake, restore, dispatch.
    let capture = capture_file(CAPTURE_RIP, CAPTURE_RSP);
    let blocked_generation = table
        .save_context(tid, &capture, &xsave, &mut frame.0)
        .expect("record the deschedule capture");
    assert_eq!(
        blocked_generation,
        initial_generation + 1,
        "generations advance across the lifecycle"
    );
    table.block(tid, BlockReason::Io).expect("block");
    assert!(table.saved_context(tid).expect("context").is_saved());
    table.unblock(tid).expect("wake");
    let reloaded = table
        .restore_context(tid, &frame.0, &mut xsave_out)
        .expect("the woken thread's capture restores");
    assert_eq!(reloaded, capture);
    table.dispatch(tid).expect("dispatch");
    assert!(!table.saved_context(tid).expect("context").is_saved());

    // The signal-delivery pattern: a re-capture on a Blocked thread.
    table
        .save_context(tid, &capture, &xsave, &mut frame.0)
        .expect("record before blocking again");
    table.block(tid, BlockReason::Futex).expect("block");
    let pre_signal = guard_frame(&frame.0);
    let signal = capture_file(PREEMPT_RIP, CAPTURE_RSP);
    let signal_generation = table
        .save_context(tid, &signal, &xsave, &mut frame.0)
        .expect("the signal-delivery re-capture on a Blocked thread");
    assert_eq!(signal_generation, blocked_generation + 2);
    assert_eq!(
        table
            .restore_context(tid, &pre_signal.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextStale,
        "the re-capture makes the earlier frame stale"
    );

    // The preempt path: capture, preempt, dispatch.
    table.unblock(tid).expect("wake");
    table.dispatch(tid).expect("dispatch");
    table
        .save_context(tid, &capture, &xsave, &mut frame.0)
        .expect("record the preemption capture");
    table.preempt(tid).expect("preempt");
    assert!(table.saved_context(tid).expect("context").is_saved());
    table.dispatch(tid).expect("dispatch after preemption");
    assert!(!table.saved_context(tid).expect("context").is_saved());

    // Exit and destroy scrub the record.
    table.exit(tid, 0).expect("exit");
    let exited_record = table.saved_context(tid).expect("context");
    assert!(!exited_record.is_saved(), "exit scrubs the context");
    table.destroy(tid).expect("destroy");
    let destroyed_record = table.saved_context(tid).expect("context");
    assert!(!destroyed_record.is_saved(), "destroy scrubs the context");
    assert_eq!(destroyed_record.generation(), 0);
}

/// Copies a frame into a fresh aligned buffer.
// CEP:WHAT: Clones the frame bytes into a fresh aligned frame.
// CEP:WHY: The stale-frame scenarios need the earlier frame's bytes preserved while the model writes new ones into the shared buffer.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The source has the frame length.
// CEP:COST: O(FRAME_BYTES).
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests suite.
fn guard_frame(source: &[u8]) -> AlignedFrame {
    let mut guard = frame_buffer();
    guard.0.copy_from_slice(source);
    guard
}

#[test]
// CEP:ID: CS-c155
// CEP:WHAT: Verifies the foreign-and-stale frame immunity of the validity-generational discipline: another thread's frame never restores in either direction, an earlier frame of the same thread never restores after a re-capture, a frame from a reaped-and-respawned slot never restores against the new tenant, all-zero, all-maximum, and walking-pattern byte regions classify as the wrong shape, and the table-global generation counter issues strictly increasing distinct generations across threads.
// CEP:WHY: The generation match is the anti-stale and anti-foreign defense (threat model TM-3 class): the port hands the scheduler one frame per deschedule, and a wrong hand-off (a stale frame, another thread's frame, or garbage) must fail closed instead of loading foreign registers; the monotonicity witness pins the table-global counter that makes the defense sound.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table with two Running threads.
// CEP:COST: offline test execution; O(1) per probe.
// CEP:EVIDENCE: cargo test -p civ-thread test_foreign_and_stale_frames_never_restore; Kani harness CS-b66.
fn test_foreign_and_stale_frames_never_restore() {
    let mut table = build(SLOTS);
    let first = table
        .spawn(valid_stack(), OWNER_A, AFFINITY_A)
        .expect("spawn first");
    table.admit(first).expect("admit first");
    table.dispatch(first).expect("dispatch first");
    let second = table
        .spawn(valid_stack(), OWNER_B, AFFINITY_A)
        .expect("spawn second");
    table.admit(second).expect("admit second");
    table.dispatch(second).expect("dispatch second");

    let capture_a = capture_file(CAPTURE_RIP, CAPTURE_RSP);
    let capture_b = capture_file(PREEMPT_RIP, CAPTURE_RSP);
    let xsave_a = xsave_fill(XSAVE_FILL_A);
    let xsave_b = xsave_fill(XSAVE_FILL_B);
    let mut frame_a = frame_buffer();
    let mut frame_b = frame_buffer();
    let mut xsave_out = xsave_fill(0);

    let generation_a = table
        .save_context(first, &capture_a, &xsave_a, &mut frame_a.0)
        .expect("save first");
    let generation_b = table
        .save_context(second, &capture_b, &xsave_b, &mut frame_b.0)
        .expect("save second");
    assert_eq!(
        generation_b,
        generation_a + 1,
        "the table-global counter issues distinct increasing generations"
    );
    assert_ne!(generation_a, generation_b);

    // A foreign frame never restores, in either direction.
    assert_eq!(
        table
            .restore_context(first, &frame_b.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextStale,
        "the second thread's frame is stale for the first"
    );
    assert_eq!(
        table
            .restore_context(second, &frame_a.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextStale,
        "the first thread's frame is stale for the second"
    );
    // The control: each own frame restores.
    assert_eq!(
        table
            .restore_context(first, &frame_a.0, &mut xsave_out)
            .expect("own frame restores"),
        capture_a
    );
    assert_eq!(xsave_out, xsave_a);

    // An earlier frame of the same thread after a re-capture.
    let saved_first = guard_frame(&frame_a.0);
    let recapture_generation = table
        .save_context(first, &capture_a, &xsave_a, &mut frame_a.0)
        .expect("re-capture the first thread");
    assert_eq!(
        table
            .restore_context(first, &saved_first.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextStale,
        "the earlier frame of the same thread is stale after a re-capture"
    );

    // A frame from a reaped-and-respawned slot never restores for the new
    // tenant of the slot.
    table.exit(second, 0).expect("exit second");
    table.destroy(second).expect("destroy second");
    table.reap(second).expect("reap second");
    let respawn = table
        .spawn(valid_stack(), OWNER_B, AFFINITY_A)
        .expect("respawn in the freed slot");
    assert_eq!(respawn.slot_index(), second.slot_index());
    table.admit(respawn).expect("admit respawn");
    table.dispatch(respawn).expect("dispatch respawn");
    let respawn_generation = table
        .save_context(respawn, &capture_b, &xsave_b, &mut frame_b.0)
        .expect("save respawn");
    assert_eq!(
        respawn_generation,
        recapture_generation + 1,
        "the respawn's save issues the next table-global generation after every earlier save"
    );
    assert_eq!(
        table
            .restore_context(respawn, &frame_b.0, &mut xsave_out)
            .expect("the respawn's own fresh frame restores"),
        capture_b
    );
    assert_eq!(
        table
            .restore_context(
                respawn,
                &forge_generation(&frame_b.0, generation_b).0,
                &mut xsave_out
            )
            .unwrap_err(),
        ThreadError::ContextStale,
        "a guessed earlier generation is stale for the new tenant"
    );
    assert_eq!(
        table
            .restore_context(
                respawn,
                &forge_generation(&frame_b.0, u64::MAX).0,
                &mut xsave_out
            )
            .unwrap_err(),
        ThreadError::ContextStale,
        "a guessed maximum generation is stale for the new tenant"
    );
    assert_eq!(
        table
            .restore_context(respawn, &frame_a.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextStale,
        "the earlier thread's frame is stale for the new tenant of the slot"
    );

    // Random-ish byte regions classify as the wrong shape (aligned probes,
    // so the alignment check passes and the magic check is what fires).
    let zeros = frame_buffer();
    assert_eq!(
        table
            .restore_context(first, &zeros.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextShape
    );
    let mut ones = frame_buffer();
    ones.0.fill(0xFF);
    assert_eq!(
        table
            .restore_context(first, &ones.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextShape
    );
    let mut walking = frame_buffer();
    for (position, byte) in walking.0.iter_mut().enumerate() {
        *byte = (position % 251) as u8;
    }
    assert_eq!(
        table
            .restore_context(first, &walking.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextShape,
        "a walking pattern is not the magic tag"
    );
}

/// Builds a frame copy with one generation word replaced.
// CEP:WHAT: Clones the frame bytes with the generation word overwritten.
// CEP:WHY: The guessed-generation scenarios need a well-formed frame whose generation word is the attacker's guess.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The source has the frame length.
// CEP:COST: O(FRAME_BYTES).
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests suite.
fn forge_generation(source: &[u8], generation: u64) -> AlignedFrame {
    let mut probe = frame_buffer();
    probe.0.copy_from_slice(source);
    set_frame_word(&mut probe.0, WORD_BYTES, generation);
    probe
}

#[test]
// CEP:ID: CS-c156
// CEP:WHAT: Verifies the register-file read surface: every general-purpose register reads back exactly the value given to the constructor (the per-register injectivity over all thirteen selectors), the modeled RFLAGS word reads back unmasked, two files differing in exactly one register compare unequal, the default file is the all-zero image, and the file equality used by the round-trip matrices is exact.
// CEP:WHY: The typed image is the interpreted surface of the frame (design.md 3.3 register context, ticket CEP-92): a selector that aliased two registers, or a flags read that masked bits, would silently corrupt the restored execution state; the injectivity sweep pins every selector against a distinct value.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the constants are pairwise distinct.
// CEP:COST: offline test execution; O(1) per read.
// CEP:EVIDENCE: cargo test -p civ-thread test_register_file_surface; Kani harness CS-b64.
fn test_register_file_surface() {
    let file = capture_file(CAPTURE_RIP, CAPTURE_RSP);
    let selectors = [
        (GeneralRegister::Rip, CAPTURE_RIP),
        (GeneralRegister::Rsp, CAPTURE_RSP),
        (GeneralRegister::Rbp, CAPTURE_RBP),
        (GeneralRegister::Rbx, CAPTURE_RBX),
        (GeneralRegister::R12, CAPTURE_R12),
        (GeneralRegister::R13, CAPTURE_R13),
        (GeneralRegister::R14, CAPTURE_R14),
        (GeneralRegister::R15, CAPTURE_R15),
        (GeneralRegister::Rax, CAPTURE_RAX),
        (GeneralRegister::Rcx, CAPTURE_RCX),
        (GeneralRegister::Rdx, CAPTURE_RDX),
        (GeneralRegister::Rsi, CAPTURE_RSI),
        (GeneralRegister::Rdi, CAPTURE_RDI),
    ];
    for (selector, value) in selectors {
        assert_eq!(
            file.read(selector),
            value,
            "each selector reads back its own register"
        );
    }
    assert_eq!(file.rflags(), CAPTURE_RFLAGS, "the flags word is unmasked");

    let all_max = RegisterFile::new(
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
        u64::MAX,
    );
    assert_eq!(all_max.read(GeneralRegister::R15), u64::MAX);
    assert_eq!(
        all_max.rflags(),
        u64::MAX,
        "the maximum flags word is legal"
    );

    let default_file = RegisterFile::default();
    assert_eq!(default_file.read(GeneralRegister::Rip), 0);
    assert_eq!(default_file.read(GeneralRegister::Rdi), 0);
    assert_eq!(default_file.rflags(), 0);
    assert_eq!(
        default_file,
        RegisterFile::new(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        "the default image is the all-zero image"
    );

    let differing = RegisterFile::new(
        CAPTURE_RIP,
        CAPTURE_RSP,
        CAPTURE_RBP,
        CAPTURE_RBX,
        CAPTURE_R12.wrapping_add(1),
        CAPTURE_R13,
        CAPTURE_R14,
        CAPTURE_R15,
        CAPTURE_RAX,
        CAPTURE_RCX,
        CAPTURE_RDX,
        CAPTURE_RSI,
        CAPTURE_RDI,
        CAPTURE_RFLAGS,
    );
    assert_ne!(
        differing, file,
        "files differing in exactly one register compare unequal"
    );
    assert_ne!(file, all_max);
    assert_eq!(file, capture_file(CAPTURE_RIP, CAPTURE_RSP));
}
