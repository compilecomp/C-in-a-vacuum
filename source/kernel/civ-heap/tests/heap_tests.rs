// CEP:FILE: source/kernel/civ-heap/tests/heap_tests.rs
// CEP:WHAT: Adversarial-dominant integration test suite for the CIV kernel heap: config validation matrix, exhaustion exactness with LIFO reuse, forged and stale handle refusal with transactional state, zero-on-alloc and poison-on-free with constructor and destructor hook semantics, stats invariance over a deterministic LCG interleaving, and the size-class boundary matrix.
// CEP:WHY: Standards 61.1 (the happy path is a lie) and 61.4 (reality curve) require the suite to be dominated by worst-case and adversarial scenarios; design.md 19.1 requires unit tests for every subsystem; design.md 4.5 requires the double-free and use-after-free obligations to be pinned by executable evidence.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; 64-bit usize (the overflow-shaped backing tests construct required lengths above 2^32, which needs a 64-bit host to exist as a value). Test-only code may use std formatting (CC class).
// CEP:COST: offline; runtime cost irrelevant (evidence generation).
// CEP:EVIDENCE: cargo test -p civ-heap (recorded in verification/evidence/).
// CEP:SECURITY: Scenarios model threat-model TM-1/TM-2/TM-3 adversaries: forged u64 handles, double frees, stale generations, misaligned and overflow-shaped configurations, and exact-boundary exhaustion.
// CEP:TEST-CLASS: Integration (adversarial-dominant)
// CEP:TEST-TARGET: civ-heap slab allocator, config validation, size-class table
// CEP:TEST-QUOTA: 6 scenario suites in this file (MEM-c07..MEM-c12) plus the wave-W6 suites in large_object_tests.rs, typed_slot_tests.rs, and cache_frontend_tests.rs; Kani bounded proofs per src/proofs.rs, src/proofs_integrity.rs, src/proofs_classes.rs, src/proofs_large.rs, src/proofs_typed.rs, and src/proofs_cache.rs (12 harnesses); targeted fuzz harness deferred to the cep_hunt infrastructure (ticket CEP-90), with Kani bounded proofs as the declared substitute within their bounds
// CEP:TEST-DISTRIBUTION: 6 adversarial suites (100%): validation matrices, refusals, boundaries, and interleavings; happy-path behavior is asserted only as the baseline of each adversarial matrix
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3, 50 tests per confirmed bug)
// CEP:TEST-EVIDENCE: cargo test -p civ-heap output recorded in verification/evidence/test-run.log

//! Adversarial-dominant integration tests for the kernel heap.

use civ_heap::{
    HeapError, SizeClassTable, Slab, SlabConfig, SlotBytes, SlotHandle, SlotMeta, POISON_BYTE,
};

/// Object size of the test slabs.
const OBJECT_SIZE: usize = 32;
/// Slot capacity of the test slabs.
const SLOTS: usize = 16;
/// Backing length of the test slabs.
const BACKING_LEN: usize = OBJECT_SIZE * SLOTS;
/// A middle slot index for reuse and ordering checks.
const MIDDLE: usize = 8;
/// Fill byte for caller-provided backing contents.
const FILL_BYTE: u8 = 0xFF;
/// Marker written by the constructor-hook scenarios.
const INIT_MARKER: u8 = 0xC3;
/// Marker written by the destructor-hook scenarios.
const FINALIZE_MARKER: u8 = 0x3C;
/// Deterministic LCG multiplier (Knuth 64-bit).
const LCG_MULTIPLIER: u64 = 6364136223846793005;
/// Deterministic LCG increment (Knuth 64-bit).
const LCG_INCREMENT: u64 = 1442695040888963407;
/// Deterministic LCG seed.
const LCG_SEED: u64 = 88172645463325252;
/// Interleaving length of the stats-invariance suite.
const LCG_STEPS: usize = 4096;
/// Shift extracting the high word of an LCG draw.
const LCG_PICK_SHIFT: u32 = 32;
/// Class sizes, indexed by class index.
const CLASS_SIZES: [usize; 9] = [8, 16, 32, 64, 128, 256, 512, 1024, 2048];
/// First request above the largest class.
const ABOVE_TOP: usize = 2049;
/// Forged raw handle values: end-sentinel shape, high-bits garbage,
/// out-of-range index, in-range-but-free slot, and a live slot with a
/// forged generation.
const FORGED_RAW: [u64; 5] = [
    u64::MAX,
    0xDEAD_BEEF_0000_0000,
    (SLOTS as u64) | 0x0000_0000_1234_5678,
    ((SLOTS - 1) as u64),
    0x0000_0001_0000_000F,
];
/// Width of the free-list link in bytes.
const LINK_WIDTH: usize = 8;

/// Builds a test slab over the provided backing and metadata.
// CEP:WHAT: Constructs the standard test slab over caller-owned arrays.
// CEP:WHY: The adversarial suites need one shared, valid geometry so failures localize to the behavior under test, not the setup.
// CEP:STATUS: complete
// CEP:FAILURE: Panics only on an invalid test configuration, which is a broken test, never a code-path result.
// CEP:ASSUMES: The slices have the exact test geometry (BACKING_LEN and SLOTS).
// CEP:COST: O(SLOTS) construction.
// CEP:EVIDENCE: cargo test -p civ-heap.
fn build_slab<'a>(
    backing: &'a mut [u8],
    meta: &'a mut [SlotMeta],
    zero_on_alloc: bool,
    poison_on_free: bool,
) -> Slab<'a> {
    let config = SlabConfig::new(OBJECT_SIZE, SLOTS, zero_on_alloc, poison_on_free)
        .expect("test configuration must be valid");
    Slab::new(&config, backing, meta).expect("test geometry must be valid")
}

/// Advances the deterministic LCG by one step.
// CEP:WHAT: Steps the deterministic 64-bit LCG.
// CEP:WHY: The interleaving suite needs reproducible pseudo-random operation choice with no external dependency (standards 61.4 reality curve).
// CEP:STATUS: complete
// CEP:FAILURE: none; total function (wrapping arithmetic by definition of the generator).
// CEP:ASSUMES: The generator is not cryptographic; it exists for determinism, not secrecy.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-heap test_stats_invariant_lcg_interleavings.
fn lcg_next(state: u64) -> u64 {
    state
        .wrapping_mul(LCG_MULTIPLIER)
        .wrapping_add(LCG_INCREMENT)
}

/// Stores a handle in the first free tracker cell.
// CEP:WHAT: Records one live handle in the fixed-size tracker array.
// CEP:WHY: The interleaving suites track live handles without relying on the slab under test.
// CEP:STATUS: complete
// CEP:FAILURE: none; a full tracker drops the handle, which the consistency assertions expose.
// CEP:ASSUMES: The tracker has a free cell whenever a handle is stored.
// CEP:COST: O(SLOTS).
// CEP:EVIDENCE: cargo test -p civ-heap.
fn store_handle(live: &mut [Option<SlotHandle>], handle: SlotHandle) {
    let mut index = 0;
    while index < live.len() {
        if live[index].is_none() {
            live[index] = Some(handle);
            return;
        }
        index += 1;
    }
}

// CEP:WHAT: Rejects every structurally invalid configuration and every backing or metadata length mismatch, accepts the full widened 8..=2048 object-size range (ticket CEP-106 geometry) at the boundaries and interior, renders every error without panicking, and hits the SlotBytes Overflow and InvalidArgument arms directly (the only reachable Overflow path in the crate on 64-bit hosts).
// CEP:WHY: Guards the fail-closed construction boundary (threat model TM-1/TM-2): misaligned sizes, out-of-range sizes at both the 8-byte floor and the 2048-byte ceiling, zero capacity, the handle-encoding ceiling, exact-length mismatches in both directions, and required lengths whose computation exceeds 32 bits must all classify as typed errors, never as silent acceptance or panic; the byte primitive's own error taxonomy must be exercised, not only displayed, so a regression in its bounds or domain checks fails a test instead of only a message string.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: 64-bit host usize; the overflow-shaped required length (512 * 2^32) exists as a value but not as a slice.
// CEP:COST: offline test execution; runtime cost irrelevant to the kernel image.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b11 covers construction over symbolic values.
// CEP:ID: MEM-c07
#[test]
fn test_config_validation_matrix() {
    let invalid_sizes: [usize; 6] = [0, 12, 20, 2052, 2056, 4096];
    for size in invalid_sizes {
        let result = SlabConfig::new(size, SLOTS, false, false);
        assert_eq!(result, Err(HeapError::InvalidArgument), "size {size}");
    }
    let boundary_sizes: [usize; 2] = [SlabConfig::MIN_OBJECT_SIZE, SlabConfig::MAX_OBJECT_SIZE];
    for size in boundary_sizes {
        let result = SlabConfig::new(size, 1, true, true);
        assert!(result.is_ok(), "boundary size {size} must be valid");
    }
    let interior_sizes: [usize; 5] = [8, 512, 520, 1024, 2040];
    for size in interior_sizes {
        let result = SlabConfig::new(size, 1, false, false);
        assert!(result.is_ok(), "interior size {size} must be valid");
    }
    let result = SlabConfig::new(OBJECT_SIZE, 0, false, false);
    assert_eq!(result, Err(HeapError::InvalidArgument));
    let result = SlabConfig::new(OBJECT_SIZE, SlabConfig::SLOT_INDEX_LIMIT, false, false);
    assert!(
        result.is_ok(),
        "capacity at the handle ceiling must be valid"
    );
    let result = SlabConfig::new(OBJECT_SIZE, SlabConfig::SLOT_INDEX_LIMIT + 1, false, false);
    assert_eq!(result, Err(HeapError::InvalidArgument));
    let mut backing = [0u8; BACKING_LEN];
    let mut long_backing = [0u8; BACKING_LEN + 1];
    let mut meta = [SlotMeta::empty(); SLOTS];
    let mut long_meta = [SlotMeta::empty(); SLOTS + 1];
    let config = SlabConfig::new(OBJECT_SIZE, SLOTS, false, false).unwrap();
    let result = Slab::new(&config, &mut backing[..BACKING_LEN - 1], &mut meta);
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "short backing"
    );
    let result = Slab::new(&config, &mut long_backing[..], &mut meta);
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "long backing"
    );
    let result = Slab::new(&config, &mut backing, &mut meta[..SLOTS - 1]);
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "short metadata"
    );
    let result = Slab::new(&config, &mut backing, &mut long_meta[..]);
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "long metadata"
    );
    let mut huge_meta = [SlotMeta::empty(); SLOTS];
    let huge = SlabConfig::new(
        SlabConfig::MAX_OBJECT_SIZE,
        SlabConfig::SLOT_INDEX_LIMIT,
        false,
        false,
    )
    .unwrap();
    let result = Slab::new(&huge, &mut backing, &mut huge_meta);
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "overflow-shaped required length must classify as mismatch"
    );
    let messages: [&str; 14] = [
        "slab has no free slot",
        "invalid slab configuration",
        "backing or metadata length mismatch",
        "arithmetic overflow in slab computation",
        "handle slot index outside the slab",
        "slot is not live (double free or never allocated)",
        "handle generation is stale",
        "request exceeds the largest size class; route to the large-object allocator",
        "zero-sized request",
        "request fits the size-class table; route to the per-class slabs",
        "large-object backing has no free frame run of the required size",
        "large-object region registry has no free entry",
        "typed slot operation names the wrong object type",
        "class index outside the size-class table",
    ];
    let errors: [HeapError; 14] = [
        HeapError::Exhausted,
        HeapError::InvalidArgument,
        HeapError::BackingMismatch,
        HeapError::Overflow,
        HeapError::InvalidSlot,
        HeapError::SlotNotLive,
        HeapError::StaleHandle,
        HeapError::RequestTooLarge,
        HeapError::ZeroSizedRequest,
        HeapError::RequestTooSmall,
        HeapError::LargeBackingExhausted,
        HeapError::LargeRegistryFull,
        HeapError::TypeMismatch,
        HeapError::InvalidClass,
    ];
    let mut index = 0;
    while index < errors.len() {
        let rendered = format!("{}", errors[index]);
        assert_eq!(rendered, messages[index], "display must be stable");
        index += 1;
    }
    let mut slot_bytes = [0u8; LINK_WIDTH + 1];
    let result = SlotBytes::new(&mut slot_bytes).read_u64_le(usize::MAX);
    assert!(
        matches!(result, Err(HeapError::Overflow)),
        "offset past the usize domain must classify Overflow, not wrap"
    );
    let result = SlotBytes::new(&mut slot_bytes).write_u64_le(usize::MAX, 0);
    assert!(
        matches!(result, Err(HeapError::Overflow)),
        "offset past the usize domain must classify Overflow, not wrap"
    );
    let result = SlotBytes::new(&mut slot_bytes).read_u64_le(LINK_WIDTH);
    assert!(
        matches!(result, Err(HeapError::InvalidArgument)),
        "window crossing the slice end must classify InvalidArgument"
    );
    let result = SlotBytes::new(&mut slot_bytes).write_u64_le(LINK_WIDTH, 0);
    assert!(
        matches!(result, Err(HeapError::InvalidArgument)),
        "window crossing the slice end must classify InvalidArgument"
    );
    assert_eq!(
        slot_bytes[LINK_WIDTH], 0,
        "the refused write must not store the first window byte"
    );
}

// CEP:WHAT: Allocates every slot, verifies exhaustion arrives exactly one allocation later, and verifies free-then-alloc reuses the exact freed slot with the advanced generation (LIFO).
// CEP:WHY: Guards exact accounting (CIV-REQ-006) and reuse identity: over-allocation slack, premature exhaustion, and non-LIFO reuse would all surface here.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; fresh slab hands out slots in ascending index order.
// CEP:COST: offline test execution; runtime cost irrelevant to the kernel image.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b08.
// CEP:ID: MEM-c08
#[test]
fn test_exhaustion_exactness_and_lifo_reuse() {
    let mut backing = [0u8; BACKING_LEN];
    let mut meta = [SlotMeta::empty(); SLOTS];
    let mut slab = build_slab(&mut backing, &mut meta, false, false);
    let first = slab.alloc().expect("fresh slab must allocate");
    assert_eq!(first.slot_index(), 0, "fresh slab hands out slot zero");
    let mut handles: [Option<SlotHandle>; SLOTS] = [None; SLOTS];
    handles[0] = Some(first);
    let mut seen: u16 = 1;
    let mut index = 1;
    while index < SLOTS {
        let handle = slab.alloc().expect("alloc must succeed before exhaustion");
        let bit = 1u16 << handle.slot_index();
        assert_eq!(seen & bit, 0, "slot handed out twice while live");
        seen |= bit;
        handles[index] = Some(handle);
        assert_eq!(slab.live_count(), index as u64 + 1);
        assert_eq!(slab.free_count(), (SLOTS - index - 1) as u64);
        index += 1;
    }
    assert!(matches!(slab.alloc(), Err(HeapError::Exhausted)));
    assert_eq!(slab.live_count(), slab.capacity());
    assert_eq!(slab.live_count(), slab.live_popcount());
    let victim = handles[MIDDLE].expect("tracker cell must hold a handle");
    slab.free(victim).expect("live handle must free");
    assert_eq!(slab.free_count(), 1);
    assert_eq!(slab.live_count(), (SLOTS - 1) as u64);
    let reused = slab.alloc().expect("one free must re-enable one alloc");
    assert_eq!(reused.slot_index(), victim.slot_index(), "LIFO reuse");
    assert_eq!(
        reused.generation(),
        victim.generation() + 1,
        "generation advance"
    );
    assert!(matches!(slab.alloc(), Err(HeapError::Exhausted)));
    let mut drain = 0;
    while drain < SLOTS {
        if drain != MIDDLE {
            if let Some(handle) = handles[drain] {
                assert!(
                    slab.free(handle).is_ok(),
                    "drain must free every other handle"
                );
            }
        }
        drain += 1;
    }
    assert_eq!(slab.live_count(), 1);
    assert!(slab.free(reused).is_ok());
    assert_eq!(slab.live_count(), 0);
    assert_eq!(slab.free_count(), slab.capacity());
}

// CEP:WHAT: Refuses double frees transactionally, refuses stale-generation handles after slot reuse, refuses forged raw handles (high bits, out-of-range index, free slot, wrong generation) on both free and slot_mut, and verifies the control state never moves on any refusal.
// CEP:WHY: Guards design.md 4.5 no-double-free and no-use-after-free over the untrusted handle space (threat model TM-3): every refusal must be typed and leave state bit-for-bit unchanged.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; runtime cost irrelevant to the kernel image.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b09 over the full u64 space.
// CEP:ID: MEM-c09
#[test]
fn test_free_refuses_forged_and_stale_handles() {
    let mut backing = [0u8; BACKING_LEN];
    let mut meta = [SlotMeta::empty(); SLOTS];
    let mut slab = build_slab(&mut backing, &mut meta, false, false);
    let first = slab.alloc().expect("fresh slab must allocate");
    let before = (slab.live_count(), slab.state().1, slab.live_popcount());
    slab.free(first).expect("live handle must free");
    let after_free = (slab.live_count(), slab.state().1, slab.live_popcount());
    let result = slab.free(first);
    assert_eq!(result, Err(HeapError::SlotNotLive), "double free refused");
    assert_eq!(
        (slab.live_count(), slab.state().1, slab.live_popcount()),
        after_free,
        "double free must not mutate state"
    );
    let second = slab.alloc().expect("freed slot must be reusable");
    assert_eq!(second.slot_index(), first.slot_index(), "reuse identity");
    let result = slab.free(first);
    assert_eq!(result, Err(HeapError::StaleHandle), "stale handle refused");
    let result = slab.slot_mut(first);
    assert_eq!(result, Err(HeapError::StaleHandle), "stale access refused");
    for raw in FORGED_RAW {
        let forged = SlotHandle::from_raw(raw);
        let free_result = slab.free(forged);
        let access_result = slab.slot_mut(forged);
        assert!(
            matches!(
                free_result,
                Err(HeapError::InvalidSlot)
                    | Err(HeapError::SlotNotLive)
                    | Err(HeapError::StaleHandle)
            ),
            "forged free must fail closed: {raw:#x}"
        );
        assert!(
            matches!(
                access_result,
                Err(HeapError::InvalidSlot)
                    | Err(HeapError::SlotNotLive)
                    | Err(HeapError::StaleHandle)
            ),
            "forged access must fail closed: {raw:#x}"
        );
    }
    let wrong_generation = SlotHandle::pack(second.slot_index(), second.generation() + 1);
    let result = slab.free(wrong_generation);
    assert_eq!(
        result,
        Err(HeapError::StaleHandle),
        "wrong generation refused"
    );
    assert_eq!(
        slab.live_count(),
        before.0,
        "live count restored to first state"
    );
    assert_eq!(slab.live_popcount(), before.2);
    assert_eq!(slab.live_count() + slab.free_count(), slab.capacity());
}

// CEP:WHAT: Verifies zero-on-alloc clears every slot byte, verifies poison-on-free fills the freed slot body with POISON_BYTE behind the link (overwriting the destructor hook's marker), verifies the modes are off when off (caller bytes surface, the finalize marker beyond the link bytes survives release), and pins the constructor and destructor hook ordering plus the transactional rollback of a failed constructor hook.
// CEP:WHY: Guards design.md 1.3 zero-on-allocation and memory poisoning and the design.md 4.3 constructor and destructor semantics: the modes must do exactly what their flags say, the hooks must run in the documented order, and a failed hook must not leak a live handle or corrupt accounting.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the backing array outlives the slab via block scoping so freed bytes can be inspected.
// CEP:COST: offline test execution; runtime cost irrelevant to the kernel image.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b10 (write bounds for both modes).
// CEP:ID: MEM-c10
#[test]
fn test_zero_poison_and_hook_semantics() {
    let mut backing = [FILL_BYTE; BACKING_LEN];
    let mut meta = [SlotMeta::empty(); SLOTS];
    {
        let mut slab = build_slab(&mut backing, &mut meta, true, false);
        let handle = slab.alloc().expect("fresh slab must allocate");
        let slot = slab.slot_mut(handle).expect("live handle must access");
        assert!(
            slot.iter().all(|byte| *byte == 0),
            "zero-on-alloc must clear every slot byte"
        );
        let result = slab.alloc_with_init(init_ok);
        assert!(result.is_ok(), "constructor hook must succeed");
        let hooked = result.expect("hooked handle");
        let slot = slab.slot_mut(hooked).expect("hooked handle must access");
        assert_eq!(slot[0], INIT_MARKER, "hook writes must be visible");
        let before = (slab.live_count(), slab.state().1, slab.live_popcount());
        let result = slab.alloc_with_init(init_fails);
        assert_eq!(
            result,
            Err(HeapError::InvalidArgument),
            "hook error must propagate verbatim"
        );
        assert_eq!(
            (slab.live_count(), slab.state().1, slab.live_popcount()),
            before,
            "failed hook must roll back control state"
        );
        let rolled = slab
            .alloc()
            .expect("rolled-back slot must be reusable immediately");
        assert_eq!(
            rolled.slot_index(),
            hooked.slot_index() + 1,
            "rollback returns the slot to the list head"
        );
        assert_eq!(
            rolled.generation(),
            hooked.generation() + 1,
            "rollback must advance the rolled-back slot's generation"
        );
        let stale_epoch = SlotHandle::pack(rolled.slot_index(), rolled.generation() - 1);
        let result = slab.slot_mut(stale_epoch);
        assert_eq!(
            result,
            Err(HeapError::StaleHandle),
            "rolled-back epoch is stale"
        );
    }
    let mut backing = [FILL_BYTE; BACKING_LEN];
    let mut meta = [SlotMeta::empty(); SLOTS];
    {
        let mut slab = build_slab(&mut backing, &mut meta, false, true);
        let handle = slab.alloc().expect("fresh slab must allocate");
        let slot = slab.slot_mut(handle).expect("live handle must access");
        let mut offset = 0;
        while offset < slot.len() {
            slot[offset] = FINALIZE_MARKER;
            offset += 1;
        }
        let result = slab.free_with_finalize(handle, Some(finalize_hook));
        assert!(result.is_ok(), "destructor hook must free");
    }
    let start = 0;
    let mut offset = start + LINK_WIDTH;
    while offset < start + OBJECT_SIZE {
        assert_eq!(
            backing[offset], POISON_BYTE,
            "poison must fill the slot body at offset {offset}"
        );
        offset += 1;
    }
    assert_eq!(backing[start], 1, "link encodes the next head");
    let mut offset = start + 1;
    while offset < start + LINK_WIDTH {
        assert_eq!(backing[offset], 0, "link high bytes are zero");
        offset += 1;
    }
    let mut backing = [FILL_BYTE; BACKING_LEN];
    let mut meta = [SlotMeta::empty(); SLOTS];
    {
        let mut slab = build_slab(&mut backing, &mut meta, false, false);
        let handle = slab.alloc().expect("fresh slab must allocate");
        let slot = slab.slot_mut(handle).expect("live handle must access");
        assert_eq!(slot[0], 1, "the slab-written link surfaces without zeroing");
        let mut offset = LINK_WIDTH;
        while offset < OBJECT_SIZE {
            assert_eq!(
                slot[offset], FILL_BYTE,
                "prior body bytes surface at {offset}"
            );
            offset += 1;
        }
        slab.free_with_finalize(handle, Some(finalize_hook))
            .expect("destructor hook must free with poison off");
    }
    assert_eq!(
        backing[LINK_WIDTH], FINALIZE_MARKER,
        "the finalize write beyond the link bytes survives when poison is off"
    );
    assert_eq!(backing[0], 1, "the release path wrote only the link bytes");
    let mut offset = 1;
    while offset < LINK_WIDTH {
        assert_eq!(backing[offset], 0, "link high bytes are zero");
        offset += 1;
    }
    let mut offset = LINK_WIDTH + 1;
    while offset < OBJECT_SIZE {
        assert_eq!(
            backing[offset], FILL_BYTE,
            "untouched body bytes keep the caller fill"
        );
        offset += 1;
    }
}

/// Constructor hook that writes its marker and succeeds.
// CEP:WHAT: Test constructor hook: one marker write, success.
// CEP:WHY: The hook-semantics suite needs a succeeding hook whose observable effect is one byte.
// CEP:STATUS: complete
// CEP:FAILURE: none; returns Ok.
// CEP:ASSUMES: The slot is at least one byte.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-heap test_zero_poison_and_hook_semantics.
fn init_ok(bytes: &mut [u8]) -> Result<(), HeapError> {
    bytes[0] = INIT_MARKER;
    Ok(())
}

/// Constructor hook that writes its marker and fails.
// CEP:WHAT: Test constructor hook: one marker write, typed failure.
// CEP:WHY: The rollback scenario needs a hook that mutates before failing, pinning that partial writes stay contained.
// CEP:STATUS: complete
// CEP:FAILURE: Returns InvalidArgument by construction.
// CEP:ASSUMES: The slot is at least two bytes.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-heap test_zero_poison_and_hook_semantics.
fn init_fails(bytes: &mut [u8]) -> Result<(), HeapError> {
    bytes[0] = INIT_MARKER;
    Err(HeapError::InvalidArgument)
}

/// Destructor hook that writes its marker beyond the free-list link bytes.
// CEP:WHAT: Test destructor hook: one marker write past the eight-byte link window.
// CEP:WHY: The ordering scenario needs a hook whose write lands outside the link bytes: with poison-on-free on, the pattern overwrites it; with poison off, it survives in the backing store after release, pinning that the hook runs before the release sequence.
// CEP:STATUS: complete
// CEP:FAILURE: none; returns unit.
// CEP:ASSUMES: The slot is at least nine bytes.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-heap test_zero_poison_and_hook_semantics.
fn finalize_hook(bytes: &mut [u8]) {
    bytes[LINK_WIDTH] = FINALIZE_MARKER;
}

// CEP:WHAT: Runs a deterministic 4096-step LCG interleaving of allocations and frees and asserts the accounting invariant, the counter and popcount agreement, and live-handle distinctness after every step.
// CEP:WHY: Guards crate invariant 2 under interleavings that mix allocation, reuse, and exhaustion in one sequence; a counter that drifts from the metadata scan is detectable corruption, and this test is the detector.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the LCG sequence is deterministic, so any failure reproduces exactly.
// CEP:COST: offline test execution; O(LCG_STEPS * SLOTS).
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b10 (bounded interleavings).
// CEP:ID: MEM-c11
#[test]
fn test_stats_invariant_lcg_interleavings() {
    let mut backing = [0u8; BACKING_LEN];
    let mut meta = [SlotMeta::empty(); SLOTS];
    let mut slab = build_slab(&mut backing, &mut meta, true, true);
    let mut handles: [Option<SlotHandle>; SLOTS] = [None; SLOTS];
    let mut draws = LCG_SEED;
    let mut step = 0;
    while step < LCG_STEPS {
        draws = lcg_next(draws);
        if draws & 1 == 0 {
            if let Ok(handle) = slab.alloc() {
                store_handle(&mut handles, handle);
            }
        } else {
            let pick = (draws >> LCG_PICK_SHIFT) as usize % SLOTS;
            if let Some(handle) = handles[pick] {
                assert!(
                    slab.free(handle).is_ok(),
                    "tracked live handle must free at step {step}"
                );
                handles[pick] = None;
            }
        }
        assert_eq!(
            slab.live_count() + slab.free_count(),
            slab.capacity(),
            "accounting invariant at step {step}"
        );
        assert_eq!(
            slab.live_count(),
            slab.live_popcount(),
            "counter must agree with metadata at step {step}"
        );
        let mut seen: u16 = 0;
        let mut index = 0;
        while index < SLOTS {
            if let Some(handle) = handles[index] {
                let bit = 1u16 << handle.slot_index();
                assert_eq!(
                    seen & bit,
                    0,
                    "two live handles share a slot at step {step}"
                );
                seen |= bit;
            }
            index += 1;
        }
        assert_eq!(
            seen.count_ones() as u64,
            slab.live_count(),
            "tracker agreement"
        );
        step += 1;
    }
}

// CEP:WHAT: Pins the size-class boundary matrix (0, 8, 9, 2048, 2049, and every class edge), the class-index to object-size mapping, the typed rejections, and the minimality of every accepted class.
// CEP:WHY: Guards the routing contract (design.md 4.3): zero requests and oversized requests must fail closed with typed errors, and every accepted request must map to the smallest covering power of two.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution; O(2048) boundary walk.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b12 over the full request space.
// CEP:ID: MEM-c12
#[test]
fn test_size_class_boundary_matrix() {
    let result = SizeClassTable::class_index_for_size(0);
    assert_eq!(result, Err(HeapError::ZeroSizedRequest), "zero request");
    let result = SizeClassTable::class_index_for_size(ABOVE_TOP);
    assert_eq!(result, Err(HeapError::RequestTooLarge), "oversized request");
    let result = SizeClassTable::class_index_for_size(SizeClassTable::MAX_CLASS_SIZE);
    assert_eq!(result, Ok(SizeClassTable::CLASS_COUNT - 1), "top boundary");
    let result = SizeClassTable::class_index_for_size(SizeClassTable::MAX_CLASS_SIZE - 1);
    assert_eq!(
        result,
        Ok(SizeClassTable::CLASS_COUNT - 1),
        "just below top"
    );
    let result = SizeClassTable::class_index_for_size(SizeClassTable::MIN_CLASS_SIZE);
    assert_eq!(result, Ok(0), "bottom boundary");
    let result = SizeClassTable::class_index_for_size(SizeClassTable::MIN_CLASS_SIZE + 1);
    assert_eq!(result, Ok(1), "first interior boundary");
    let result = SizeClassTable::object_size_for_class(SizeClassTable::CLASS_COUNT);
    assert_eq!(result, Err(HeapError::InvalidArgument), "class count index");
    let result = SizeClassTable::object_size_for_class(u32::MAX);
    assert_eq!(result, Err(HeapError::InvalidArgument), "far index");
    let mut index = 0;
    while index < CLASS_SIZES.len() {
        let size = CLASS_SIZES[index];
        let result = SizeClassTable::class_index_for_size(size);
        assert_eq!(result, Ok(index as u32), "exact class size {size}");
        let result = SizeClassTable::object_size_for_class(index as u32);
        assert_eq!(result, Ok(size), "exact class index {index}");
        if index > 0 {
            let previous = CLASS_SIZES[index - 1];
            let result = SizeClassTable::class_index_for_size(previous);
            assert_eq!(
                result,
                Ok(index as u32 - 1),
                "previous class size maps down"
            );
            let result = SizeClassTable::class_index_for_size(previous + 1);
            assert_eq!(result, Ok(index as u32), "first request of class {index}");
        }
        index += 1;
    }
    let mut request = 1;
    while request <= SizeClassTable::MAX_CLASS_SIZE {
        let class =
            SizeClassTable::class_index_for_size(request).expect("in-range request must classify");
        let size = SizeClassTable::object_size_for_class(class).expect("class index must resolve");
        assert!(size >= request, "class must cover request {request}");
        assert!(
            size == SizeClassTable::MIN_CLASS_SIZE || size / 2 < request,
            "class must be minimal for request {request}"
        );
        request += 1;
    }
}
