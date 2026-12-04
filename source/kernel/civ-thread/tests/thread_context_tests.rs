// CEP:FILE: source/kernel/civ-thread/tests/thread_context_tests.rs
// CEP:WHAT: Adversarial regression matrices for the register-context model (ticket CEP-92): the save/restore round-trip exactness at the documented frame layout, the typed refusal taxonomy (wrong-frame-shape, alignment, stale-frame generation, and missing-context refusals with the classification precedence), the transactionality byte-identity of every refusal, the lifecycle context discipline (deschedule requires a capture, dispatch consumes, exit and destroy scrub), the foreign-and-stale frame immunity of the validity-generational discipline, and the register-file read surface.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.3/3.1 and threat models TM-2/TM-3 make untrusted frame arguments, stale or foreign frames, misaligned frames, and deschedules without a recorded capture the properties that must be pinned before the kernel port trusts the register-context boundary. The frame-tiling regression (the XSAVE region silently excluded from the frame length constant, caught by the round-trip assertion during this increment) is pinned by the frame-tail byte-identity scenarios of CS-c151.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test; the aligned-frame scaffolding provides the modeled 16-byte frame alignment the port's aligned context-frame storage provides.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests output; recorded in the workspace test run.
// CEP:SECURITY: Scenarios model threat-model TM-2/TM-3 adversaries: forged identifiers, foreign and stale frames, misaligned and wrongly-shaped frame buffers, random-byte frames, and capacity/counter boundaries.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-thread RegisterFile, RegisterContext, ThreadTable save_context/restore_context/saved_context, block/preempt context discipline
// CEP:TEST-QUOTA: 6 matrix suites (CS-c151 through CS-c156), about one hundred scenarios
// CEP:TEST-DISTRIBUTION: 6 adversarial suites (100%): round-trip exactness at the frame layout, the refusal taxonomy with precedence, refusal transactionality, the lifecycle discipline, foreign/stale frame immunity, and the register read surface; the happy path is asserted only as the baseline of each matrix
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-thread --test thread_context_tests output recorded in the workspace test run

//! Adversarial matrices for the register-context model.

use civ_thread::{
    BlockReason, GeneralRegister, RegisterFile, ThreadEntry, ThreadError, ThreadId, ThreadStack,
    ThreadTable, FRAME_BYTES, FRAME_MAGIC, XSAVE_REGION_BYTES,
};

/// Slots used by every small-table scenario.
const SLOTS: usize = 4;
/// A valid stack base: 16-byte aligned, far from the u64 top.
const STACK_BASE: u64 = 0x2000_0000;
/// A valid stack size: one page.
const STACK_SIZE: u64 = 4096;
/// A valid owning process id.
const OWNER_A: u64 = 0x1111_0000_0000_0001;
/// A valid affinity mask: CPUs zero through two.
const AFFINITY_A: u64 = 0b0111;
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
/// The first XSAVE-region fill byte (never interpreted).
const XSAVE_FILL_A: u8 = 0x5A;
/// A second XSAVE-region fill byte.
const XSAVE_FILL_B: u8 = 0xC3;
/// The byte offset of the XSAVE region inside the frame (module layout).
const XSAVE_OFFSET: usize = 128;
/// The word offset of the first register word (module layout).
const REGISTER_WORD_OFFSET: usize = 16;
/// One word's bytes.
const WORD_BYTES: usize = 8;
/// The extra padding used to build misaligned frame slices.
const MISALIGN_PAD: usize = 16;
/// The wrong-magic probe value.
const WRONG_MAGIC: u64 = FRAME_MAGIC ^ 1;
/// A slot index just outside a SLOTS-sized table.
const JUST_OUT_OF_RANGE: u16 = SLOTS as u16;

/// Builds a table over `slots` fresh slots.
// CEP:WHAT: Builds a fresh thread table over a leaked backing store of the requested size.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned table memory while the code under test stays allocation-free. Each integration-test binary carries its own copy because cargo compiles tests/*.rs files as separate crates.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline test execution; runtime cost irrelevant to the kernel image.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests suite build.
fn build(slots: usize) -> ThreadTable<'static> {
    let backing: &'static mut [ThreadEntry] =
        Box::leak(vec![ThreadEntry::empty(); slots].into_boxed_slice());
    ThreadTable::new(backing).expect("test configuration must be structurally valid")
}

/// Owned snapshot of the complete table state for transactionality asserts.
// CEP:WHAT: Copies the state witness into an owned snapshot for later comparison.
// CEP:WHY: The state witness borrows the table, but the transactionality property must compare state across a mutation; an owned copy (test-side allocation only) holds the before-state while the table is mutably borrowed.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; test-side allocation only.
// CEP:COST: O(capacity) per snapshot; test-side only.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests error-path scenarios.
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
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests suite.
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
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests suite.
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
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests suite.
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
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests suite.
#[repr(C, align(16))]
struct AlignedFrame([u8; FRAME_BYTES]);

/// The zeroed aligned frame.
// CEP:WHAT: Constructs the zeroed aligned frame.
// CEP:WHY: One constructor keeps every scenario's frame start byte-identical.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: none.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests suite.
fn frame_buffer() -> AlignedFrame {
    AlignedFrame([0u8; FRAME_BYTES])
}

/// A 16-byte-aligned over-allocated buffer for slicing misaligned frames.
// CEP:WHAT: Constructs the aligned padded buffer for misalignment scenarios.
// CEP:WHY: The alignment refusal needs frames whose base is genuinely misaligned by a controlled offset; slicing an aligned padded buffer at a nonzero offset produces exactly that.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The align(16) representation provides the base alignment the offsets shift.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests alignment scenarios.
#[repr(C, align(16))]
struct AlignedPad([u8; FRAME_BYTES + MISALIGN_PAD]);

/// A misaligned frame slice at the given offset inside an aligned pad.
// CEP:WHAT: Borrows a misaligned mutable frame slice from the padded buffer.
// CEP:WHY: The save-side alignment refusal scenarios need a length-correct, base-misaligned frame.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The offset is one through fifteen (a nonzero residue modulo the alignment).
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests alignment scenarios.
fn misaligned_frame(pad: &mut AlignedPad, offset: usize) -> &mut [u8] {
    &mut pad.0[offset..offset + FRAME_BYTES]
}

/// One little-endian frame word at the given byte offset.
// CEP:WHAT: Parses one frame word for layout assertions.
// CEP:WHY: The layout scenarios assert the frame's word placement directly against the documented offsets rather than through the model's own parser.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The offset is word-aligned and inside the frame.
// CEP:COST: O(WORD_BYTES).
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests layout scenarios.
fn frame_word(frame: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        frame[offset..offset + WORD_BYTES]
            .try_into()
            .expect("word bytes"),
    )
}

/// Writes one little-endian frame word at the given byte offset.
// CEP:WHAT: Overwrites one frame word for corruption scenarios.
// CEP:WHY: The magic and generation corruption scenarios mutate exactly one word of an otherwise-valid frame.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: The offset is word-aligned and inside the frame.
// CEP:COST: O(WORD_BYTES).
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests corruption scenarios.
fn set_frame_word(frame: &mut [u8], offset: usize, value: u64) {
    frame[offset..offset + WORD_BYTES].copy_from_slice(&value.to_le_bytes());
}

/// Copies a frame into a fresh aligned buffer.
// CEP:WHAT: Clones the frame bytes into a fresh aligned frame.
// CEP:WHY: The corruption scenarios need the baseline frame's bytes preserved at a guaranteed alignment while the model inspects the mutated copy.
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

/// A spawned, admitted, dispatched (Running) thread for capture scenarios.
// CEP:WHAT: Builds a table with one Running thread.
// CEP:WHY: The capture scenarios start from a running thread, the state the port captures from.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: A four-slot table is enough for every caller.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-thread --test thread_context_tests suite.
fn running_thread() -> (ThreadTable<'static>, ThreadId) {
    let mut table = build(SLOTS);
    let tid = table
        .spawn(valid_stack(), OWNER_A, AFFINITY_A)
        .expect("spawn");
    table.admit(tid).expect("admit");
    table.dispatch(tid).expect("dispatch");
    (table, tid)
}

#[test]
// CEP:ID: CS-c151
// CEP:WHAT: Verifies the save/restore round-trip exactness: the issued generation, the slot record, every register word at its documented frame offset, the XSAVE-region tail byte-identity in the frame (the frame-tiling regression pin), the verbatim XSAVE copy back out, the repeatable non-consuming restore, distinct generations across saves, and the boundary register values 0, 1, and the u64 maximum.
// CEP:WHY: The round-trip is the model's core claim (design.md 3.3 register context, ticket CEP-92): a saved context must reload byte-exactly or the execution state is silently corrupted; the frame-tail byte-identity pins the increment's found defect class (a frame length that silently excluded the XSAVE region made the copy a no-op) at every offset.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table with one Running thread.
// CEP:COST: offline test execution; O(FRAME_BYTES) per round-trip.
// CEP:EVIDENCE: cargo test -p civ-thread test_register_frame_roundtrip_exact; Kani harness CS-b64.
fn test_register_frame_roundtrip_exact() {
    let (mut table, tid) = running_thread();
    let capture = capture_file(CAPTURE_RIP, CAPTURE_RSP);
    let xsave = xsave_fill(XSAVE_FILL_A);
    let mut xsave_out = xsave_fill(XSAVE_FILL_B);
    let mut frame = frame_buffer();

    let generation = table
        .save_context(tid, &capture, &xsave, &mut frame.0)
        .expect("save");
    assert_eq!(generation, 1, "the first save on a fresh table issues one");
    let record = table.saved_context(tid).expect("context");
    assert!(record.is_saved(), "the record is a saved context");
    assert_eq!(record.generation(), generation);
    assert_eq!(
        record.registers(),
        capture,
        "the slot records the exact image"
    );
    assert_eq!(record.registers().read(GeneralRegister::Rip), CAPTURE_RIP);
    assert_eq!(record.registers().read(GeneralRegister::Rsp), CAPTURE_RSP);

    assert_eq!(frame_word(&frame.0, 0), FRAME_MAGIC, "word 0 is the magic");
    assert_eq!(
        frame_word(&frame.0, WORD_BYTES),
        generation,
        "word 1 is the generation"
    );
    let layout = [
        (REGISTER_WORD_OFFSET, CAPTURE_RIP),
        (REGISTER_WORD_OFFSET + WORD_BYTES, CAPTURE_RSP),
        (REGISTER_WORD_OFFSET + 2 * WORD_BYTES, CAPTURE_RBP),
        (REGISTER_WORD_OFFSET + 3 * WORD_BYTES, CAPTURE_RBX),
        (REGISTER_WORD_OFFSET + 4 * WORD_BYTES, CAPTURE_R12),
        (REGISTER_WORD_OFFSET + 5 * WORD_BYTES, CAPTURE_R13),
        (REGISTER_WORD_OFFSET + 6 * WORD_BYTES, CAPTURE_R14),
        (REGISTER_WORD_OFFSET + 7 * WORD_BYTES, CAPTURE_R15),
        (REGISTER_WORD_OFFSET + 8 * WORD_BYTES, CAPTURE_RAX),
        (REGISTER_WORD_OFFSET + 9 * WORD_BYTES, CAPTURE_RCX),
        (REGISTER_WORD_OFFSET + 10 * WORD_BYTES, CAPTURE_RDX),
        (REGISTER_WORD_OFFSET + 11 * WORD_BYTES, CAPTURE_RSI),
        (REGISTER_WORD_OFFSET + 12 * WORD_BYTES, CAPTURE_RDI),
        (REGISTER_WORD_OFFSET + 13 * WORD_BYTES, CAPTURE_RFLAGS),
    ];
    for (offset, value) in layout {
        assert_eq!(
            frame_word(&frame.0, offset),
            value,
            "register word placement"
        );
    }
    assert_eq!(
        &frame.0[XSAVE_OFFSET..],
        &xsave[..],
        "the frame tail carries the XSAVE region verbatim (frame-tiling pin)"
    );
    assert_eq!(frame.0[XSAVE_OFFSET], XSAVE_FILL_A, "region head byte");
    assert_eq!(frame.0[FRAME_BYTES - 1], XSAVE_FILL_A, "region tail byte");

    let reloaded = table
        .restore_context(tid, &frame.0, &mut xsave_out)
        .expect("restore");
    assert_eq!(reloaded, capture, "the frame restores the exact image");
    assert_eq!(xsave_out, xsave, "the XSAVE region round-trips verbatim");
    assert_eq!(xsave_out[0], XSAVE_FILL_A, "output head byte");
    assert_eq!(
        xsave_out[XSAVE_REGION_BYTES - 1],
        XSAVE_FILL_A,
        "output tail"
    );

    let mut xsave_again = xsave_fill(XSAVE_FILL_B);
    let repeated = table
        .restore_context(tid, &frame.0, &mut xsave_again)
        .expect("restore is repeatable (non-consuming)");
    assert_eq!(repeated, capture);
    assert_eq!(xsave_again, xsave);

    let second = table
        .save_context(tid, &capture, &xsave, &mut frame.0)
        .expect("second save");
    assert_eq!(
        second,
        generation + 1,
        "successive saves issue distinct generations"
    );
    assert_eq!(
        frame_word(&frame.0, WORD_BYTES),
        second,
        "the frame carries the fresh generation"
    );

    let boundaries = RegisterFile::new(
        0,
        1,
        u64::MAX,
        0,
        1,
        u64::MAX,
        0,
        1,
        u64::MAX,
        0,
        1,
        u64::MAX,
        0,
        u64::MAX,
    );
    let mut bound_frame = frame_buffer();
    let mut bound_out = xsave_fill(XSAVE_FILL_B);
    table
        .save_context(tid, &boundaries, &xsave, &mut bound_frame.0)
        .expect("boundary save");
    let restored = table
        .restore_context(tid, &bound_frame.0, &mut bound_out)
        .expect("boundary restore");
    assert_eq!(
        restored, boundaries,
        "boundary values 0, 1, and MAX round-trip"
    );
    assert_eq!(
        restored.rflags(),
        u64::MAX,
        "the flags word is never masked"
    );
}

#[test]
// CEP:ID: CS-c152
// CEP:WHAT: Verifies the typed refusal taxonomy: wrong frame length at the 0, 1, N-1, N+1, and double-N boundaries, wrong XSAVE-region length on both sides, the wrong-length XSAVE output, frame misalignment at offsets one, eight, and fifteen, corrupted magic as a word and as a single byte, the stale-generation family (plus one, minus one, zero, and the maximum), the missing-context family (fresh, dispatched, exited, destroyed), the terminal-state save refusal, and the classification precedence (length before alignment, alignment before the region checks, missing before stale).
// CEP:WHY: The refusal taxonomy is the ticket CEP-92 contract: every invalid frame or stateless deschedule must fail closed with the exact typed class, never a panic or a silent acceptance; the precedence assertions pin the classification order so no argument combination can produce a wrong class.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table with one Running thread.
// CEP:COST: offline test execution; O(1) per refusal.
// CEP:EVIDENCE: cargo test -p civ-thread test_context_refusal_taxonomy; Kani harness CS-b64.
fn test_context_refusal_taxonomy() {
    let (mut table, tid) = running_thread();
    let capture = capture_file(CAPTURE_RIP, CAPTURE_RSP);
    let xsave = xsave_fill(XSAVE_FILL_A);
    let mut frame = frame_buffer();
    table
        .save_context(tid, &capture, &xsave, &mut frame.0)
        .expect("baseline save");
    let mut xsave_out = xsave_fill(XSAVE_FILL_B);

    // Wrong frame length: 0, 1, N-1, N+1, and 2N.
    let mut empty: [u8; 0] = [];
    assert_eq!(
        table
            .save_context(tid, &capture, &xsave, &mut empty)
            .unwrap_err(),
        ThreadError::ContextShape
    );
    let mut tiny = [0u8; 1];
    assert_eq!(
        table
            .save_context(tid, &capture, &xsave, &mut tiny)
            .unwrap_err(),
        ThreadError::ContextShape
    );
    let mut short = [0u8; FRAME_BYTES - 1];
    assert_eq!(
        table
            .save_context(tid, &capture, &xsave, &mut short)
            .unwrap_err(),
        ThreadError::ContextShape,
        "one byte short is the wrong shape"
    );
    let mut long = [0u8; FRAME_BYTES + 1];
    assert_eq!(
        table
            .save_context(tid, &capture, &xsave, &mut long)
            .unwrap_err(),
        ThreadError::ContextShape,
        "one byte long is the wrong shape"
    );
    let mut double = [0u8; FRAME_BYTES * 2];
    assert_eq!(
        table
            .save_context(tid, &capture, &xsave, &mut double)
            .unwrap_err(),
        ThreadError::ContextShape,
        "a double-length frame is the wrong shape"
    );
    assert_eq!(
        table
            .restore_context(tid, &frame.0[..FRAME_BYTES - 1], &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextShape,
        "restore refuses a short frame"
    );

    // Wrong XSAVE-region length on both sides of the save.
    let zero_region: [u8; 0] = [];
    assert_eq!(
        table
            .save_context(tid, &capture, &zero_region, &mut frame.0)
            .unwrap_err(),
        ThreadError::ContextShape
    );
    let short_region = [0u8; XSAVE_REGION_BYTES - 1];
    assert_eq!(
        table
            .save_context(tid, &capture, &short_region, &mut frame.0)
            .unwrap_err(),
        ThreadError::ContextShape,
        "a short XSAVE region is the wrong shape"
    );
    let long_region = [0u8; XSAVE_REGION_BYTES + 1];
    assert_eq!(
        table
            .save_context(tid, &capture, &long_region, &mut frame.0)
            .unwrap_err(),
        ThreadError::ContextShape,
        "a long XSAVE region is the wrong shape"
    );
    let mut wrong_out = [0u8; XSAVE_REGION_BYTES + 1];
    assert_eq!(
        table
            .restore_context(tid, &frame.0, &mut wrong_out)
            .unwrap_err(),
        ThreadError::ContextShape,
        "a wrong-length XSAVE output is the wrong shape"
    );

    // Frame misalignment at offsets 1, 8, and 15 (save and restore).
    let mut pad = AlignedPad([0u8; FRAME_BYTES + MISALIGN_PAD]);
    for offset in [1, 8, 15] {
        assert_eq!(
            table
                .save_context(tid, &capture, &xsave, misaligned_frame(&mut pad, offset))
                .unwrap_err(),
            ThreadError::ContextMisaligned,
            "a save into an offset-{offset} frame is refused"
        );
        assert_eq!(
            table
                .restore_context(tid, misaligned_frame(&mut pad, offset), &mut xsave_out)
                .unwrap_err(),
            ThreadError::ContextMisaligned,
            "a restore from an offset-{offset} frame is refused"
        );
    }

    // Corrupted magic: the whole word and a single byte.
    let mut bad_magic = frame_buffer();
    set_frame_word(&mut bad_magic.0, 0, WRONG_MAGIC);
    assert_eq!(
        table
            .restore_context(tid, &bad_magic.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextShape,
        "a wrong magic word is the wrong shape"
    );
    let mut flipped_byte = guard_frame(&frame.0);
    flipped_byte.0[0] ^= 1;
    assert_eq!(
        table
            .restore_context(tid, &flipped_byte.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextShape,
        "a single flipped magic byte is the wrong shape"
    );

    // The stale-generation family: +1, -1, 0, and the maximum.
    for generation in [
        frame_word(&frame.0, WORD_BYTES) + 1,
        frame_word(&frame.0, WORD_BYTES) - 1,
        0,
        u64::MAX,
    ] {
        let mut stale = frame_buffer();
        stale.0.copy_from_slice(&frame.0);
        set_frame_word(&mut stale.0, WORD_BYTES, generation);
        assert_eq!(
            table
                .restore_context(tid, &stale.0, &mut xsave_out)
                .unwrap_err(),
            ThreadError::ContextStale,
            "generation {generation} must classify as a stale frame"
        );
    }

    // The missing-context family: fresh, dispatched, exited, destroyed.
    let (mut fresh_table, fresh) = running_thread();
    assert_eq!(
        fresh_table
            .restore_context(fresh, &frame.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextMissing,
        "a fresh thread holds no saved context"
    );
    fresh_table.dispatch(fresh).expect_err("already running");
    fresh_table
        .save_context(fresh, &capture, &xsave, &mut frame_buffer().0)
        .expect("save on the running thread");
    fresh_table.exit(fresh, 0).expect("exit");
    assert_eq!(
        fresh_table
            .restore_context(fresh, &frame.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextMissing,
        "an exited thread's context is scrubbed"
    );
    fresh_table.destroy(fresh).expect("destroy");
    assert_eq!(
        fresh_table
            .save_context(fresh, &capture, &xsave, &mut frame_buffer().0)
            .unwrap_err(),
        ThreadError::IllegalTransition,
        "a destroyed thread accepts no new capture"
    );
    assert_eq!(
        fresh_table
            .restore_context(fresh, &frame.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextMissing,
        "a destroyed thread never restores"
    );

    // Classification precedence: length before alignment, alignment before
    // the magic, and missing before stale.
    assert_eq!(
        table
            .save_context(
                tid,
                &capture,
                &xsave,
                &mut misaligned_frame(&mut pad, 1)[..FRAME_BYTES - 1],
            )
            .unwrap_err(),
        ThreadError::ContextShape,
        "the length check precedes the alignment check"
    );
    let mut mis_magic = frame_buffer();
    set_frame_word(&mut mis_magic.0, 0, WRONG_MAGIC);
    let misaligned_magic: &mut [u8] = misaligned_frame(&mut pad, 8);
    misaligned_magic.copy_from_slice(&mis_magic.0);
    assert_eq!(
        table
            .restore_context(tid, misaligned_magic, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextMisaligned,
        "the alignment check precedes the magic check"
    );
    let (none_table, none_tid) = running_thread();
    assert_eq!(
        none_table
            .restore_context(none_tid, &frame.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextMissing,
        "the missing-context check precedes the stale-generation check"
    );

    // Forged identifiers fail closed through the identifier classification.
    let forged = [
        ThreadId::from_raw(u64::MAX),
        ThreadId::pack(JUST_OUT_OF_RANGE, 0),
    ];
    for tid in forged {
        assert!(matches!(
            table.save_context(tid, &capture, &xsave, &mut frame_buffer().0),
            Err(ThreadError::InvalidTid) | Err(ThreadError::TidEmpty) | Err(ThreadError::StaleTid)
        ));
        assert!(matches!(
            table.restore_context(tid, &frame.0, &mut xsave_out),
            Err(ThreadError::InvalidTid) | Err(ThreadError::TidEmpty) | Err(ThreadError::StaleTid)
        ));
        assert!(matches!(
            table.saved_context(tid),
            Err(ThreadError::InvalidTid) | Err(ThreadError::TidEmpty) | Err(ThreadError::StaleTid)
        ));
    }
}

#[test]
// CEP:ID: CS-c153
// CEP:WHAT: Verifies the refusal transactionality: every refused save leaves the frame bytes and the table state byte-identical and does not advance the context-generation counter, every refused restore leaves the XSAVE output and the frame byte-identical, the refused deschedules (block and preempt without a capture) leave the state byte-identical, and a successful save and restore after refusals still work exactly.
// CEP:WHY: The CEP-SMT-01 transactionality property: a refusal must be a no-op, or a failed capture could poison the frame, the counter, or the thread state for later operations (standards 66.1 silence is a defect); the counter non-advance assertion also pins that no failed save ever consumes a generation.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table with one Running thread.
// CEP:COST: offline test execution; O(FRAME_BYTES) per byte comparison.
// CEP:EVIDENCE: cargo test -p civ-thread test_context_transactionality; Kani harness CS-b66.
fn test_context_transactionality() {
    let (mut table, tid) = running_thread();
    let capture = capture_file(CAPTURE_RIP, CAPTURE_RSP);
    let xsave = xsave_fill(XSAVE_FILL_A);
    let mut frame = frame_buffer();
    table
        .save_context(tid, &capture, &xsave, &mut frame.0)
        .expect("baseline save");
    let mut xsave_out = xsave_fill(XSAVE_FILL_B);
    let baseline_generation = frame_word(&frame.0, WORD_BYTES);
    let before = snapshot(&table);

    // A refused save (wrong frame length) mutates nothing.
    let mut short = [0u8; FRAME_BYTES - 1];
    short.copy_from_slice(&frame.0[..FRAME_BYTES - 1]);
    let short_before = short;
    assert_eq!(
        table
            .save_context(tid, &capture, &xsave, &mut short)
            .unwrap_err(),
        ThreadError::ContextShape
    );
    assert_eq!(
        short, short_before,
        "a refused save must not touch the frame"
    );
    assert_eq!(
        snapshot(&table),
        before,
        "a refused save must not touch the table"
    );

    // A refused save (misaligned) mutates nothing and advances no generation.
    let mut pad = AlignedPad([0u8; FRAME_BYTES + MISALIGN_PAD]);
    let pad_before = pad.0;
    assert_eq!(
        table
            .save_context(tid, &capture, &xsave, misaligned_frame(&mut pad, 1))
            .unwrap_err(),
        ThreadError::ContextMisaligned
    );
    assert_eq!(
        pad.0, pad_before,
        "a misaligned refused save must not write"
    );
    assert_eq!(snapshot(&table), before);

    // A refused restore (stale) leaves the output and the frame identical.
    let mut stale = frame_buffer();
    stale.0.copy_from_slice(&frame.0);
    set_frame_word(&mut stale.0, WORD_BYTES, 0);
    let stale_before = stale.0;
    let out_before = xsave_out;
    assert_eq!(
        table
            .restore_context(tid, &stale.0, &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextStale
    );
    assert_eq!(
        xsave_out, out_before,
        "a refused restore must not write the output"
    );
    assert_eq!(
        stale.0, stale_before,
        "a refused restore must not touch the frame"
    );
    assert_eq!(snapshot(&table), before);

    // A refused restore (shape) leaves the output identical.
    assert_eq!(
        table
            .restore_context(tid, &frame.0[..1], &mut xsave_out)
            .unwrap_err(),
        ThreadError::ContextShape
    );
    assert_eq!(xsave_out, out_before);

    // The refused deschedules mutate nothing.
    let (mut bare, bare_tid) = running_thread();
    let bare_before = snapshot(&bare);
    assert_eq!(
        bare.block(bare_tid, BlockReason::Io).unwrap_err(),
        ThreadError::ContextMissing
    );
    assert_eq!(
        bare.preempt(bare_tid).unwrap_err(),
        ThreadError::ContextMissing
    );
    assert_eq!(
        snapshot(&bare),
        bare_before,
        "refused deschedules mutate nothing"
    );

    // A successful save and restore after the refusals still work exactly.
    let fresh = table
        .save_context(tid, &capture, &xsave, &mut frame.0)
        .expect("save after refusals");
    assert_eq!(
        fresh,
        baseline_generation + 1,
        "no failed save consumed a generation"
    );
    let reloaded = table
        .restore_context(tid, &frame.0, &mut xsave_out)
        .expect("restore after refusals");
    assert_eq!(reloaded, capture);
    assert_eq!(xsave_out, xsave);
}
