// CEP:FILE: source/kernel/civ-intr/tests/intr_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the interrupt model: vector allocation lifecycle and exhaustion exactness, free semantics with double-free and reserved refusal, line lifecycle and nesting bounds, storm detection over the window, registration paths with transactional claim revert, identifier fail-closed resolution and generation invalidation, affinity and masking intent, deferred ring FIFO and transactional exhaustion, statistics accounting, and the error-taxonomy display strings with the pinned constants.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.6 makes vector uniqueness, fail-closed identifiers, bounded nesting, bounded deferred work, and observable suppression the properties that must be pinned before the hardware port (tickets CEP-110/111/112) trusts the model.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for leaked backings and snapshots, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-intr output recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model adversarial callers: forged identifiers, reserved and in-use vectors, zero tokens and masks, saturated tables and rings, exhausted vector spaces.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-intr VectorAllocator, IrqTable, DeferredQueue, LineStats, IntrError taxonomy
// CEP:TEST-QUOTA: 10 scenarios per change; Kani bounded proofs per proofs.rs and proofs_table.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%); happy paths are embedded in the lifecycle and drain scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-intr output recorded in verification/evidence/test-run.log

//! Adversarial tests for the interrupt model.

use civ_intr::{
    DeferredItem, DeferredQueue, IntrError, IrqTable, LineConfig, LineEntry, LineId, RaiseOutcome,
    VectorAllocator, NESTING_BOUND, RESERVED_COUNT, RESERVED_LOW, STORM_THRESHOLD, SYSCALL_VECTOR,
    VECTOR_WORDS, X86_VECTORS,
};

const TEST_SLOTS: usize = 4;
const TEST_DEFERRED: usize = 4;
const ONE_SLOT: usize = 1;
const ONE_DEFERRED: usize = 1;
const NO_DEFERRED: usize = 0;
const FIRST_ALLOCATABLE: u8 = RESERVED_LOW;
const SECOND_ALLOCATABLE: u8 = RESERVED_LOW + 1;
const THIRD_ALLOCATABLE: u8 = RESERVED_LOW + 2;
const FOURTH_ALLOCATABLE: u8 = RESERVED_LOW + 3;
const EXCEPTION_TOP: u8 = RESERVED_LOW - 1;
const SYSCALL_NEIGHBOR: u8 = SYSCALL_VECTOR - 1;
const VECTOR_ZERO: u8 = 0;
const ALLOCATABLE_COUNT: u32 = X86_VECTORS - RESERVED_COUNT;
const PRE_CLAIMS: u32 = 5;
const TOKEN_A: u64 = 0x11;
const TOKEN_B: u64 = 0x22;
const TOKEN_C: u64 = 0x33;
const TOKEN_ZERO: u64 = 0;
const AFFINITY_A: u64 = 0x0F0F_0F0F_0F0F_0F0F;
const AFFINITY_B: u64 = 0x00FF_FF00_00FF_FF00;
const AFFINITY_ZERO: u64 = 0;
const WORK_A: u64 = 0x1001;
const WORK_B: u64 = 0x1002;
const WORK_C: u64 = 0x1003;
const WORK_D: u64 = 0x1004;
const WORK_E: u64 = 0x1005;
const SLOT_ZERO: u32 = 0;
const SLOT_TWO: u32 = 2;
const SLOT_BEYOND: u32 = 999;
const GENERATION_ZERO: u32 = 0;
const GENERATION_ONE: u32 = 1;
const THREE_ITEMS: usize = 3;
const FOUR_ITEMS: usize = 4;
const ONE_EVENT: u64 = 1;
const TWO_EVENTS: u64 = 2;
const THREE_EVENTS: u64 = 3;
const TWO_WINDOWS: u64 = 2;
const INDEX_THIRD: usize = 2;
const INDEX_FOURTH: usize = 3;
const ONE_DRAINED: usize = 1;
const EXPECTED_VECTORS: u32 = 256;
const EXPECTED_RESERVED_LOW: u8 = 32;
const EXPECTED_SYSCALL: u8 = 0x80;
const EXPECTED_RESERVED_COUNT: u32 = 33;
const EXPECTED_NESTING: u16 = 32;
const EXPECTED_STORM: u64 = 1024;
const EXPECTED_WORDS: usize = 4;
const PACK_SLOT: u32 = 0x0123_4567;
const PACK_GENERATION: u32 = 0x89AB_CDEF;
const PACKED_RAW: u64 = 0x89AB_CDEF_0123_4567;

// CEP:WHAT: Builds a fresh table over leaked backing stores.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned table memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: O(TEST_SLOTS + TEST_DEFERRED + VECTOR_WORDS) construction per call; test-side only.
// CEP:EVIDENCE: cargo test -p civ-intr suite build; results recorded in verification/evidence/test-run.log.
fn build() -> IrqTable<'static, 'static> {
    let entries: &'static mut [LineEntry] =
        Box::leak(vec![LineEntry::empty(); TEST_SLOTS].into_boxed_slice());
    let deferred: &'static mut [DeferredItem] =
        Box::leak(vec![DeferredItem::empty(); TEST_DEFERRED].into_boxed_slice());
    let bitmap: &'static mut [u64; VECTOR_WORDS] = Box::leak(Box::new([0; VECTOR_WORDS]));
    let vectors = Box::leak(Box::new(VectorAllocator::new(bitmap)));
    IrqTable::new(entries, deferred, vectors)
        .expect("test configuration must be structurally valid")
}

// CEP:WHAT: Produces a default-valid registration request with a caller-named token and mask.
// CEP:WHY: The matrix registers many lines; one constructor keeps the unvalidated-field convention visible at every call site.
// CEP:STATUS: complete
// CEP:FAILURE: none; inert data.
// CEP:ASSUMES: The token and mask are nonzero in every call.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-intr across the matrix.
fn config(handler_token: u64, affinity: u64) -> LineConfig {
    LineConfig {
        vector: None,
        handler_token,
        affinity,
        deferred: false,
    }
}

#[test]
// CEP:ID: CS-c72
// CEP:WHAT: Pins the reservation policy, the lowest-free sequence, specific-claim refusals, the syscall-vector skip, and the exact exhaustion bound of the 256-vector allocator.
// CEP:WHY: design.md 3.6 vector allocation over the shared space is the resource every device and the syscall entry draw from; the reservation policy and the exhaustion bound must be exact before the port (ticket CEP-110) binds vectors to hardware.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; the exhaustion sweep performs 223 claims.
// CEP:EVIDENCE: cargo test -p civ-intr test_vector_allocation_lifecycle.
fn test_vector_allocation_lifecycle() {
    let mut bitmap = [0; VECTOR_WORDS];
    let mut vectors = VectorAllocator::new(&mut bitmap);
    assert_eq!(vectors.allocated_count(), RESERVED_COUNT);
    assert!(vectors.is_taken(VECTOR_ZERO));
    assert!(vectors.is_taken(EXCEPTION_TOP));
    assert!(vectors.is_taken(SYSCALL_VECTOR));
    assert!(!vectors.is_taken(FIRST_ALLOCATABLE));
    assert_eq!(
        vectors.allocate_specific(EXCEPTION_TOP),
        Err(IntrError::VectorReserved)
    );
    assert_eq!(
        vectors.allocate_specific(SYSCALL_VECTOR),
        Err(IntrError::VectorReserved)
    );
    assert_eq!(vectors.allocate_specific(FIRST_ALLOCATABLE), Ok(()));
    assert_eq!(
        vectors.allocate_specific(FIRST_ALLOCATABLE),
        Err(IntrError::VectorInUse)
    );
    assert_eq!(vectors.allocate(), Some(SECOND_ALLOCATABLE));
    assert_eq!(vectors.allocate(), Some(THIRD_ALLOCATABLE));
    assert_eq!(vectors.allocate_specific(SYSCALL_NEIGHBOR), Ok(()));
    assert_eq!(vectors.allocate(), Some(FOURTH_ALLOCATABLE));
    let mut claims = 0;
    while vectors.allocate().is_some() {
        claims += 1;
    }
    assert_eq!(
        claims,
        ALLOCATABLE_COUNT - PRE_CLAIMS,
        "the exhaustion sweep leaves exactly the pre-claimed vectors"
    );
    assert_eq!(vectors.allocate(), None);
    assert_eq!(vectors.allocated_count(), X86_VECTORS);
    assert!(vectors.is_taken(VECTOR_ZERO));
}

#[test]
// CEP:ID: CS-c73
// CEP:WHAT: Pins the free semantics: successful release, double-free refusal, reserved-range refusal, and transactional bit state on every error path.
// CEP:WHY: design.md 3.6 vector release must be exact: a double free would alias two future owners onto one vector and a reserved release would corrupt CPU-exception delivery (design.md 3.7).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-intr test_vector_free_semantics.
fn test_vector_free_semantics() {
    let mut bitmap = [0; VECTOR_WORDS];
    let mut vectors = VectorAllocator::new(&mut bitmap);
    assert_eq!(vectors.allocate_specific(FIRST_ALLOCATABLE), Ok(()));
    let population = vectors.allocated_count();
    assert_eq!(vectors.free(FIRST_ALLOCATABLE), Ok(()));
    assert_eq!(
        vectors.allocated_count(),
        population - ONE_EVENT as u32,
        "the successful release drops the population by exactly one"
    );
    assert_eq!(
        vectors.free(FIRST_ALLOCATABLE),
        Err(IntrError::VectorNotAllocated),
        "a double free is refused"
    );
    assert_eq!(
        vectors.allocated_count(),
        population - ONE_EVENT as u32,
        "the double free left the bitmap bit-identical"
    );
    assert_eq!(vectors.free(VECTOR_ZERO), Err(IntrError::VectorReserved));
    assert_eq!(vectors.free(EXCEPTION_TOP), Err(IntrError::VectorReserved));
    assert_eq!(vectors.free(SYSCALL_VECTOR), Err(IntrError::VectorReserved));
    assert_eq!(
        vectors.free(SECOND_ALLOCATABLE),
        Err(IntrError::VectorNotAllocated),
        "a never-claimed vector is not allocated"
    );
    let before = vectors.allocated_count();
    assert_eq!(vectors.free(SYSCALL_VECTOR), Err(IntrError::VectorReserved));
    assert_eq!(
        vectors.free(SECOND_ALLOCATABLE),
        Err(IntrError::VectorNotAllocated)
    );
    assert_eq!(before, vectors.allocated_count());
    assert_eq!(vectors.allocate(), Some(FIRST_ALLOCATABLE));
    assert!(vectors.is_taken(FIRST_ALLOCATABLE));
}

#[test]
// CEP:ID: CS-c74
// CEP:WHAT: Pins the line lifecycle state machine (Disabled-Enabled-Disabled only, illegal transitions refused transactionally) and the nesting bound (enter to the bound, transactional refusal, leave to the floor, floor refusal).
// CEP:WHY: design.md 3.6 interrupt masking, acknowledgment, and nesting are per-line disciplines; an unbounded nesting depth would let a storm grow an unbounded handler stack, and an unrefused illegal lifecycle transition would hide enable-state bugs.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; the nesting drives perform 64 transitions.
// CEP:EVIDENCE: cargo test -p civ-intr test_line_lifecycle_and_nesting.
fn test_line_lifecycle_and_nesting() {
    let mut table = build();
    let line = table
        .register(config(TOKEN_A, AFFINITY_A))
        .expect("register");
    let fresh = table.lookup(line).expect("lookup");
    assert!(!fresh.enabled);
    assert!(!fresh.masked);
    assert_eq!(fresh.nesting_depth, 0);
    table.enable(line).expect("enable");
    assert!(table.lookup(line).expect("lookup").enabled);
    assert_eq!(
        table.enable(line),
        Err(IntrError::IllegalTransition),
        "a double enable is refused"
    );
    assert!(
        table.lookup(line).expect("lookup").enabled,
        "the refused enable left the state unchanged"
    );
    table.disable(line).expect("disable");
    assert!(!table.lookup(line).expect("lookup").enabled);
    assert_eq!(
        table.disable(line),
        Err(IntrError::IllegalTransition),
        "a double disable is refused"
    );
    let mut depth: u16 = 0;
    while depth < NESTING_BOUND {
        table.enter_nesting(line).expect("enter");
        depth += 1;
    }
    assert_eq!(
        table.lookup(line).expect("lookup").nesting_depth,
        NESTING_BOUND
    );
    assert_eq!(
        table.enter_nesting(line),
        Err(IntrError::NestingOverflow),
        "the increment at the bound is refused"
    );
    assert_eq!(
        table.lookup(line).expect("lookup").nesting_depth,
        NESTING_BOUND,
        "the refused increment left the depth unchanged"
    );
    while depth > 0 {
        table.leave_nesting(line).expect("leave");
        depth -= 1;
    }
    assert_eq!(
        table.leave_nesting(line),
        Err(IntrError::IllegalTransition),
        "the decrement at the floor is refused"
    );
    assert_eq!(
        table.lookup(line).expect("lookup").nesting_depth,
        0,
        "the refused decrement left the depth unchanged"
    );
}

#[test]
// CEP:ID: CS-c75
// CEP:WHAT: Pins the storm detection window: deliveries below the threshold never trip the verdict, the threshold event flips it (Stormed outcome), and advancing the window clears the verdict, counts the window, and preserves the total.
// CEP:WHY: design.md 3.6 interrupt storm detection is the mitigation trigger; an off-by-one threshold or a verdict that survives the window reset would fire (or never fire) mitigation at the wrong times.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; the window sweep performs 1024 raises.
// CEP:EVIDENCE: cargo test -p civ-intr test_storm_detection_window.
fn test_storm_detection_window() {
    let mut table = build();
    let line = table
        .register(config(TOKEN_A, AFFINITY_A))
        .expect("register");
    table.enable(line).expect("enable");
    let mut events: u64 = 0;
    while events < STORM_THRESHOLD - ONE_EVENT {
        assert_eq!(table.raise(line, WORK_A), Ok(RaiseOutcome::Delivered));
        events += 1;
    }
    let below = table.lookup(line).expect("lookup");
    assert!(!below.storm);
    assert_eq!(below.window_events, STORM_THRESHOLD - ONE_EVENT);
    assert_eq!(
        table.raise(line, WORK_B),
        Ok(RaiseOutcome::Stormed),
        "the threshold event trips the verdict and is still delivered"
    );
    let at_threshold = table.lookup(line).expect("lookup");
    assert!(at_threshold.storm);
    assert_eq!(at_threshold.window_events, STORM_THRESHOLD);
    table.advance_window(line).expect("advance");
    let advanced = table.lookup(line).expect("lookup");
    assert!(!advanced.storm, "the window advance clears the verdict");
    assert_eq!(advanced.window_events, 0);
    assert_eq!(advanced.windows, ONE_EVENT);
    assert_eq!(advanced.events_total, STORM_THRESHOLD);
}

#[test]
// CEP:ID: CS-c76
// CEP:WHAT: Pins the registration paths: lowest-free and specific vectors, reserved and in-use and validation refusals, slot exhaustion with transactional claim revert, and vector-space exhaustion.
// CEP:WHY: design.md 3.6 registration is where vectors, tokens, and masks enter the subsystem; a refused registration that leaks its claimed vector would silently starve the shared vector space (MSI/MSI-X sources draw from it, design.md 1.2).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-intr test_table_registration_paths.
fn test_table_registration_paths() {
    let mut table = build();
    let line_a = table
        .register(config(TOKEN_A, AFFINITY_A))
        .expect("register");
    assert_eq!(
        table.lookup(line_a).expect("lookup").vector,
        FIRST_ALLOCATABLE,
        "the first registration takes the lowest free vector"
    );
    let line_b = table
        .register(LineConfig {
            vector: Some(THIRD_ALLOCATABLE),
            handler_token: TOKEN_B,
            affinity: AFFINITY_B,
            deferred: false,
        })
        .expect("register");
    assert_eq!(
        table.lookup(line_b).expect("lookup").vector,
        THIRD_ALLOCATABLE
    );
    assert_eq!(
        table.register(LineConfig {
            vector: Some(EXCEPTION_TOP),
            handler_token: TOKEN_C,
            affinity: AFFINITY_A,
            deferred: false,
        }),
        Err(IntrError::VectorReserved)
    );
    assert_eq!(
        table.register(LineConfig {
            vector: Some(SYSCALL_VECTOR),
            handler_token: TOKEN_C,
            affinity: AFFINITY_A,
            deferred: false,
        }),
        Err(IntrError::VectorReserved)
    );
    assert_eq!(
        table.register(LineConfig {
            vector: Some(THIRD_ALLOCATABLE),
            handler_token: TOKEN_C,
            affinity: AFFINITY_A,
            deferred: false,
        }),
        Err(IntrError::VectorInUse),
        "the specific claim of a live vector is refused"
    );
    assert_eq!(
        table.register(config(TOKEN_ZERO, AFFINITY_A)),
        Err(IntrError::InvalidArgument),
        "a zero handler token is refused"
    );
    assert_eq!(
        table.register(config(TOKEN_A, AFFINITY_ZERO)),
        Err(IntrError::InvalidArgument),
        "a zero affinity mask is refused"
    );
    let line_c = table
        .register(config(TOKEN_C, AFFINITY_A))
        .expect("register");
    let line_d = table
        .register(config(TOKEN_A, AFFINITY_B))
        .expect("register");
    assert_eq!(
        table.register(config(TOKEN_B, AFFINITY_B)),
        Err(IntrError::TableFull),
        "the fifth registration exhausts the four slots"
    );
    assert!(table.lookup(line_a).is_ok());
    assert!(table.lookup(line_c).is_ok());
    assert!(table.lookup(line_d).is_ok());
    assert!(
        table.unregister(line_d).is_ok(),
        "the exhausted table still unregisters cleanly"
    );
    let mut bitmap = [0; VECTOR_WORDS];
    let mut vectors = VectorAllocator::new(&mut bitmap);
    while vectors.allocate().is_some() {}
    let mut entries = [LineEntry::empty(); ONE_SLOT];
    let mut deferred = [DeferredItem::empty(); ONE_DEFERRED];
    let mut exhausted =
        IrqTable::new(&mut entries, &mut deferred, &mut vectors).expect("construct");
    assert_eq!(
        exhausted.register(config(TOKEN_A, AFFINITY_A)),
        Err(IntrError::VectorExhausted),
        "an exhausted vector space fails closed"
    );
    let mut revert_bitmap = [0; VECTOR_WORDS];
    let mut revert_vectors = VectorAllocator::new(&mut revert_bitmap);
    let mut revert_entries = [LineEntry::empty(); ONE_SLOT];
    let mut revert_deferred = [DeferredItem::empty(); ONE_DEFERRED];
    {
        let mut single = IrqTable::new(
            &mut revert_entries,
            &mut revert_deferred,
            &mut revert_vectors,
        )
        .expect("construct");
        let occupied = single
            .register(config(TOKEN_A, AFFINITY_A))
            .expect("register");
        assert_eq!(
            single.register(config(TOKEN_B, AFFINITY_B)),
            Err(IntrError::TableFull),
            "the second registration exhausts the one slot"
        );
        assert!(single.lookup(occupied).is_ok());
    }
    assert_eq!(
        revert_vectors.allocate(),
        Some(SECOND_ALLOCATABLE),
        "the refused registration released its claimed vector back to the allocator"
    );
}

#[test]
// CEP:ID: CS-c77
// CEP:WHAT: Pins identifier safety: the encoding round trip, the stale classification after unregister across every operation, the forged-identifier classes (out of range, empty slot, stale generation), and the distinct successor after slot reuse.
// CEP:WHY: design.md 3.6 line release must close the identifier: a stale id that resolves would act on a released line, and a forged id that panics would be a remote kernel fault.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-intr test_line_id_fail_closed_generation.
fn test_line_id_fail_closed_generation() {
    let mut table = build();
    let line_a = table
        .register(config(TOKEN_A, AFFINITY_A))
        .expect("register");
    let line_b = table
        .register(config(TOKEN_B, AFFINITY_B))
        .expect("register");
    let raw = line_a.as_raw();
    assert_eq!(LineId::from_raw(raw), line_a);
    assert_eq!(line_a.slot_index(), SLOT_ZERO);
    assert_eq!(line_a.generation(), GENERATION_ZERO);
    let released = table.unregister(line_b).expect("unregister");
    assert_eq!(released, SECOND_ALLOCATABLE);
    assert_eq!(
        table.lookup(line_b),
        Err(IntrError::StaleLineId),
        "the retired identifier never resolves"
    );
    assert_eq!(table.raise(line_b, WORK_A), Err(IntrError::StaleLineId));
    assert_eq!(table.enable(line_b), Err(IntrError::StaleLineId));
    assert_eq!(table.disable(line_b), Err(IntrError::StaleLineId));
    assert_eq!(table.mask(line_b), Err(IntrError::StaleLineId));
    assert_eq!(table.unmask(line_b), Err(IntrError::StaleLineId));
    assert_eq!(
        table.set_affinity(line_b, AFFINITY_A),
        Err(IntrError::StaleLineId)
    );
    assert_eq!(table.enter_nesting(line_b), Err(IntrError::StaleLineId));
    assert_eq!(table.leave_nesting(line_b), Err(IntrError::StaleLineId));
    assert_eq!(table.advance_window(line_b), Err(IntrError::StaleLineId));
    assert_eq!(
        table.lookup(LineId::pack(SLOT_BEYOND, GENERATION_ZERO)),
        Err(IntrError::LineIdInvalid),
        "an out-of-range slot index fails closed"
    );
    assert_eq!(
        table.lookup(LineId::pack(SLOT_TWO, GENERATION_ZERO)),
        Err(IntrError::LineIdEmpty),
        "an unregistered slot fails closed"
    );
    assert_eq!(
        table.lookup(LineId::pack(SLOT_ZERO, GENERATION_ONE)),
        Err(IntrError::StaleLineId),
        "a generation mismatch fails closed"
    );
    let successor = table
        .register(config(TOKEN_C, AFFINITY_A))
        .expect("register");
    assert_eq!(successor.slot_index(), line_b.slot_index());
    assert_eq!(successor.generation(), GENERATION_ONE);
    assert_ne!(successor.as_raw(), line_b.as_raw());
    assert_eq!(
        table.lookup(line_b),
        Err(IntrError::StaleLineId),
        "the retired identifier still fails after slot reuse"
    );
    assert!(table.lookup(successor).is_ok());
    assert!(table.lookup(line_a).is_ok());
}

#[test]
// CEP:ID: CS-c78
// CEP:WHAT: Pins affinity validation and update, masking as recorded intent, the Masked outcome with drop accounting, delivery after unmask, suppression of disabled lines, and no deferred enqueue for suppressed events.
// CEP:WHY: design.md 3.6 interrupt masking and affinity are routing authorities; a zero mask silently routes to no CPU and an uncounted suppression hides masking and enable-state bugs (standards 66.1 silence is a defect).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-intr test_affinity_mask_intent.
fn test_affinity_mask_intent() {
    let mut table = build();
    let line = table
        .register(config(TOKEN_A, AFFINITY_A))
        .expect("register");
    table.enable(line).expect("enable");
    assert_eq!(
        table.set_affinity(line, AFFINITY_ZERO),
        Err(IntrError::InvalidArgument),
        "a zero affinity mask is refused"
    );
    table.set_affinity(line, AFFINITY_B).expect("set affinity");
    assert_eq!(table.lookup(line).expect("lookup").affinity, AFFINITY_B);
    assert_eq!(table.raise(line, WORK_A), Ok(RaiseOutcome::Delivered));
    table.mask(line).expect("mask");
    assert!(table.lookup(line).expect("lookup").masked);
    assert_eq!(
        table.raise(line, WORK_B),
        Ok(RaiseOutcome::Masked),
        "a masked line suppresses delivery"
    );
    let masked = table.lookup(line).expect("lookup");
    assert_eq!(masked.masked_drops, ONE_EVENT);
    assert_eq!(
        masked.events_total, ONE_EVENT,
        "the suppressed event did not count as delivered"
    );
    assert_eq!(
        masked.window_events, ONE_EVENT,
        "the suppressed event did not count in the window"
    );
    table.unmask(line).expect("unmask");
    assert!(!table.lookup(line).expect("lookup").masked);
    assert_eq!(
        table.raise(line, WORK_C),
        Ok(RaiseOutcome::Delivered),
        "delivery resumes after unmask"
    );
    table.disable(line).expect("disable must succeed");
    assert_eq!(
        table.raise(line, WORK_D),
        Ok(RaiseOutcome::Masked),
        "a disabled line suppresses delivery and counts a drop"
    );
    let disabled = table.lookup(line).expect("lookup");
    assert_eq!(disabled.masked_drops, TWO_EVENTS);
    assert_eq!(disabled.events_total, TWO_EVENTS);
    assert_eq!(table.deferred_len(), 0);
}

#[test]
// CEP:ID: CS-c79
// CEP:WHAT: Pins the deferred work ring: no enqueue for non-deferred lines, FIFO enqueue through raises, transactional capacity exhaustion, exact FIFO drain with item fidelity, and the partial drain bounded by the sink; plus the zero-length backing refusal.
// CEP:WHY: design.md 3.6 deferred interrupt work must be bounded and order-preserving; a reordered bottom half breaks device protocols and a silently dropped event hides device state changes, so the exhaustion must be typed and transactional.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-intr test_deferred_work_ring.
fn test_deferred_work_ring() {
    let mut table = build();
    let line = table
        .register(LineConfig {
            vector: None,
            handler_token: TOKEN_A,
            affinity: AFFINITY_A,
            deferred: true,
        })
        .expect("register");
    table.enable(line).expect("enable");
    let plain = table
        .register(config(TOKEN_B, AFFINITY_B))
        .expect("register");
    table.enable(plain).expect("enable");
    assert_eq!(table.raise(plain, WORK_A), Ok(RaiseOutcome::Delivered));
    assert_eq!(
        table.deferred_len(),
        0,
        "a non-deferred line never enqueues"
    );
    assert_eq!(table.raise(line, WORK_A), Ok(RaiseOutcome::Delivered));
    assert_eq!(table.raise(line, WORK_B), Ok(RaiseOutcome::Delivered));
    assert_eq!(table.raise(line, WORK_C), Ok(RaiseOutcome::Delivered));
    assert_eq!(table.raise(line, WORK_D), Ok(RaiseOutcome::Delivered));
    assert_eq!(table.deferred_len(), FOUR_ITEMS);
    let before = table.lookup(line).expect("lookup");
    assert_eq!(
        table.raise(line, WORK_E),
        Err(IntrError::DeferredFull),
        "the fifth raise against a four-slot ring is refused"
    );
    let after = table.lookup(line).expect("lookup");
    assert_eq!(
        after.events_total, before.events_total,
        "the refused raise is transactional"
    );
    assert_eq!(after.window_events, before.window_events);
    assert_eq!(table.deferred_len(), FOUR_ITEMS);
    let mut sink = [DeferredItem::empty(); ONE_DRAINED];
    let partial = table.drain_deferred(&mut sink);
    assert_eq!(partial, ONE_DRAINED, "the sink bounds the drain");
    assert_eq!(sink[0].line, line);
    assert_eq!(sink[0].work, WORK_A);
    assert_eq!(table.deferred_len(), THREE_ITEMS);
    let mut rest = [DeferredItem::empty(); TEST_DEFERRED];
    let taken = table.drain_deferred(&mut rest);
    assert_eq!(taken, THREE_ITEMS);
    assert_eq!(rest[0].line, line);
    assert_eq!(rest[0].work, WORK_B);
    assert_eq!(rest[1].line, line);
    assert_eq!(rest[1].work, WORK_C);
    assert_eq!(rest[INDEX_THIRD].line, line);
    assert_eq!(rest[INDEX_THIRD].work, WORK_D);
    assert_eq!(rest[INDEX_FOURTH].line, DeferredItem::empty().line);
    assert_eq!(table.deferred_len(), 0);
    let mut reuse = [DeferredItem::empty(); TEST_DEFERRED];
    assert_eq!(
        table.drain_deferred(&mut reuse),
        0,
        "an empty ring drains nothing"
    );
    let mut empty_backing = [DeferredItem::empty(); NO_DEFERRED];
    assert!(
        matches!(
            DeferredQueue::new(&mut empty_backing),
            Err(IntrError::InvalidArgument)
        ),
        "a zero-length deferred backing is refused"
    );
}

#[test]
// CEP:ID: CS-c80
// CEP:WHAT: Pins the statistics accounting: fresh counters are zero, delivered events count in the window and the total, suppressed events count as drops only, window advances reset the window and count windows, and the snapshot carries the identity fields.
// CEP:WHY: design.md 3.6 interrupt statistics are the observability surface for masking mistakes and storm analysis; counters that drift from the event stream would hide exactly the defects they exist to expose.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-intr test_statistics_accounting.
fn test_statistics_accounting() {
    let mut table = build();
    let delivered = table
        .register(config(TOKEN_A, AFFINITY_A))
        .expect("register");
    table.enable(delivered).expect("enable");
    let suppressed = table
        .register(config(TOKEN_B, AFFINITY_B))
        .expect("register");
    table.enable(suppressed).expect("enable");
    table.mask(suppressed).expect("mask");
    let fresh = table.lookup(delivered).expect("lookup");
    assert_eq!(fresh.events_total, 0);
    assert_eq!(fresh.masked_drops, 0);
    assert_eq!(fresh.window_events, 0);
    assert_eq!(fresh.windows, 0);
    assert_eq!(fresh.vector, FIRST_ALLOCATABLE);
    assert_eq!(fresh.handler_token, TOKEN_A);
    assert_eq!(fresh.affinity, AFFINITY_A);
    assert!(fresh.enabled);
    assert!(!fresh.deferred);
    let mut events: u64 = 0;
    while events < THREE_EVENTS {
        assert_eq!(table.raise(delivered, WORK_A), Ok(RaiseOutcome::Delivered));
        events += 1;
    }
    assert_eq!(table.raise(suppressed, WORK_B), Ok(RaiseOutcome::Masked));
    assert_eq!(table.raise(suppressed, WORK_C), Ok(RaiseOutcome::Masked));
    let accounted = table.lookup(delivered).expect("lookup");
    assert_eq!(accounted.events_total, THREE_EVENTS);
    assert_eq!(accounted.window_events, THREE_EVENTS);
    assert_eq!(accounted.masked_drops, 0);
    let dropped = table.lookup(suppressed).expect("lookup");
    assert_eq!(dropped.events_total, 0);
    assert_eq!(dropped.window_events, 0);
    assert_eq!(dropped.masked_drops, TWO_EVENTS);
    table.advance_window(delivered).expect("advance");
    table.advance_window(delivered).expect("advance");
    assert_eq!(table.raise(delivered, WORK_D), Ok(RaiseOutcome::Delivered));
    assert_eq!(table.raise(suppressed, WORK_E), Ok(RaiseOutcome::Masked));
    let windowed = table.lookup(delivered).expect("lookup");
    assert_eq!(windowed.windows, TWO_WINDOWS);
    assert_eq!(windowed.window_events, ONE_EVENT);
    assert_eq!(windowed.events_total, FOUR_ITEMS as u64);
    assert_eq!(
        table.lookup(suppressed).expect("lookup").masked_drops,
        THREE_EVENTS
    );
    assert_eq!(table.lookup(suppressed).expect("lookup").events_total, 0);
}

#[test]
// CEP:ID: CS-c81
// CEP:WHAT: Pins the error-taxonomy display strings, the architecture constants, and the identifier packing round trip.
// CEP:WHY: Fixed diagnostics (standards Law 8) and architecture facts (256 vectors, 32 CPU-exception vectors, the 0x80 syscall vector) must not drift silently; the packing round trip keeps the encoding self-consistent.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-intr test_error_display_and_constants.
fn test_error_display_and_constants() {
    assert_eq!(
        IntrError::InvalidArgument.to_string(),
        "invalid argument to interrupt subsystem"
    );
    assert_eq!(
        IntrError::VectorReserved.to_string(),
        "interrupt vector lies in a reserved range"
    );
    assert_eq!(
        IntrError::VectorInUse.to_string(),
        "interrupt vector is already allocated"
    );
    assert_eq!(
        IntrError::VectorNotAllocated.to_string(),
        "interrupt vector is not allocated"
    );
    assert_eq!(
        IntrError::VectorExhausted.to_string(),
        "no free interrupt vector in the vector space"
    );
    assert_eq!(
        IntrError::TableFull.to_string(),
        "interrupt line table has no free slot"
    );
    assert_eq!(
        IntrError::LineIdInvalid.to_string(),
        "line id slot index outside the table"
    );
    assert_eq!(
        IntrError::LineIdEmpty.to_string(),
        "line id slot is not allocated"
    );
    assert_eq!(
        IntrError::StaleLineId.to_string(),
        "stale line id (generation mismatch)"
    );
    assert_eq!(
        IntrError::IllegalTransition.to_string(),
        "requested transition is illegal from current state"
    );
    assert_eq!(
        IntrError::NestingOverflow.to_string(),
        "interrupt nesting depth is at the bound"
    );
    assert_eq!(
        IntrError::DeferredFull.to_string(),
        "deferred work ring has no free slot"
    );
    assert_eq!(X86_VECTORS, EXPECTED_VECTORS);
    assert_eq!(RESERVED_LOW, EXPECTED_RESERVED_LOW);
    assert_eq!(SYSCALL_VECTOR, EXPECTED_SYSCALL);
    assert_eq!(RESERVED_COUNT, EXPECTED_RESERVED_COUNT);
    assert_eq!(NESTING_BOUND, EXPECTED_NESTING);
    assert_eq!(STORM_THRESHOLD, EXPECTED_STORM);
    assert_eq!(VECTOR_WORDS, EXPECTED_WORDS);
    assert_eq!(
        X86_VECTORS - RESERVED_COUNT,
        ALLOCATABLE_COUNT,
        "the allocatable count is the space minus the reservation"
    );
    let packed = LineId::pack(PACK_SLOT, PACK_GENERATION);
    assert_eq!(packed.as_raw(), PACKED_RAW);
    assert_eq!(LineId::from_raw(PACKED_RAW).slot_index(), PACK_SLOT);
    assert_eq!(LineId::from_raw(PACKED_RAW).generation(), PACK_GENERATION);
    assert_eq!(
        LineId::from_raw(PACKED_RAW),
        LineId::pack(PACK_SLOT, PACK_GENERATION)
    );
}
