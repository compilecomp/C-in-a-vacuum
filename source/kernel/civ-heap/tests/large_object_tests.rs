// CEP:FILE: source/kernel/civ-heap/tests/large_object_tests.rs
// CEP:WHAT: Adversarial regression matrices for the frame-backed large-object registry (tickets CEP-104 and CEP-156): construction validation, routing refusals (zero, below-threshold, beyond-arena, overflow-shaped), the alloc/free lifecycle with exact-fit reuse and registry-full refusal, coalescing and the external-fragmentation metric, handle fail-closed with zero and poison mode semantics, and the per-entry epoch monotonicity the generation encoding's ABA-freedom argument requires.
// CEP:WHY: Standards 61.1 (the happy path is a lie) and 61.3 (50 tests per confirmed bug class) require the large-object path's failure modes to be pinned by executable evidence: every typed refusal, the partition and accounting invariants, and the security-mode write bounds.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target; 64-bit usize. The 4-frame arena (16 KiB) fits in host memory trivially; the u32-frame-count Overflow arm needs a > 16 TiB arena and is unreachable on hosts (retained defense, covered by the construction matrix's reachable arms).
// CEP:COST: offline; runtime cost irrelevant (evidence generation).
// CEP:EVIDENCE: cargo test -p civ-heap (recorded in verification/evidence/); Kani harnesses MEM-b34 and MEM-b35.
// CEP:SECURITY: Scenarios model threat-model TM-1/TM-2/TM-3 adversaries: forged u64 handles, double frees, stale generations, sub-threshold and overflow-shaped requests, and exact-boundary exhaustion.
// CEP:TEST-CLASS: Integration (adversarial-dominant)
// CEP:TEST-TARGET: civ-heap large-object registry
// CEP:TEST-QUOTA: 6 scenario suites in this file (MEM-c22..MEM-c26 and MEM-c38)
// CEP:TEST-DISTRIBUTION: 6 adversarial suites (100%): validation matrices, refusals, boundaries, interleavings, and epoch monotonicity; happy-path behavior is asserted only as the baseline of each adversarial matrix
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-heap output recorded in verification/evidence/test-run.log

//! Adversarial matrices for the large-object registry.

use civ_heap::{
    HeapError, LargeHandle, LargeObjectRegistry, LargeRegion, SizeClassTable, LARGE_FRAME_SIZE,
    POISON_BYTE,
};

/// Frames in the standard test arena.
const FRAMES: usize = 4;
/// Standard test arena length.
const ARENA_LEN: usize = LARGE_FRAME_SIZE * FRAMES;
/// Standard test registry capacity.
const REGIONS: usize = 4;
/// Fill byte for caller-provided arena contents.
const FILL_BYTE: u8 = 0xFF;
/// First request above the size-class table.
const FIRST_LARGE: usize = SizeClassTable::MAX_CLASS_SIZE + 1;
/// One frame in bytes.
const ONE_FRAME: usize = LARGE_FRAME_SIZE;
/// Two frames in bytes.
const TWO_FRAMES: usize = 2 * LARGE_FRAME_SIZE;
/// The whole test arena in bytes.
const WHOLE_ARENA: usize = ARENA_LEN;
/// A request covering three frames, above the size-class table.
const THREE_FRAMES_REQUEST: usize = 3 * LARGE_FRAME_SIZE;
/// A request beyond the whole arena.
const BEYOND_ARENA: usize = ARENA_LEN + 1;
/// Forged raw handle values for the large-object fail-closed matrix.
const FORGED_RAW: [u64; 4] = [
    u64::MAX,
    0xDEAD_BEEF_0000_0009,
    REGIONS as u64,
    0x0000_0002_0000_0003,
];

/// Copies the region registry for transactional comparisons.
// CEP:WHAT: Snapshots the region registry as an owned array.
// CEP:WHY: Byte-identity checks on refused operations need a value copy because the comparison interleaves with mutable calls.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function over the standard geometry.
// CEP:ASSUMES: The registry has REGIONS entries.
// CEP:COST: O(REGIONS).
// CEP:EVIDENCE: cargo test -p civ-heap.
fn snapshot(registry: &LargeObjectRegistry) -> [LargeRegion; REGIONS] {
    let mut copy = [LargeRegion::unused(); REGIONS];
    let mut index = 0;
    while index < REGIONS {
        copy[index] = registry.state()[index];
        index += 1;
    }
    copy
}

/// Builds the standard test registry.
// CEP:WHAT: Constructs the standard test registry over caller-owned arrays.
// CEP:WHY: The adversarial suites need one shared, valid geometry so failures localize to the behavior under test.
// CEP:STATUS: complete
// CEP:FAILURE: Panics only on an invalid test geometry, which is a broken test, never a code-path result.
// CEP:ASSUMES: The slices have the exact test geometry.
// CEP:COST: O(REGIONS).
// CEP:EVIDENCE: cargo test -p civ-heap.
fn build_registry<'a>(
    arena: &'a mut [u8],
    regions: &'a mut [LargeRegion],
    zero_on_alloc: bool,
    poison_on_free: bool,
) -> LargeObjectRegistry<'a> {
    LargeObjectRegistry::new(arena, regions, zero_on_alloc, poison_on_free)
        .expect("test geometry must be valid")
}

// CEP:ID: MEM-c22
// CEP:WHAT: Rejects a zero-length registry, a zero-length arena, and non-frame-multiple arenas; accepts the exact multiples and initializes one free run covering the whole arena with every other entry unused; construction never writes arena bytes; and the fresh-state statistics are exact (live zero, free all, largest all, fragmentation zero).
// CEP:WHY: Guards the fail-closed construction boundary (TM-1/TM-2) and the initial partition invariant that every later assertion composes over.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b34.
#[test]
fn test_large_construction_matrix() {
    let mut arena = [0u8; ARENA_LEN];
    let mut regions = [LargeRegion::unused(); REGIONS];
    let result = LargeObjectRegistry::new(&mut arena[..0], &mut regions, false, false);
    assert!(
        matches!(result, Err(HeapError::InvalidArgument)),
        "empty arena"
    );
    let result = LargeObjectRegistry::new(&mut arena, &mut regions[..0], false, false);
    assert!(
        matches!(result, Err(HeapError::InvalidArgument)),
        "empty registry"
    );
    let mut short_arena = [0u8; LARGE_FRAME_SIZE - 1];
    let result = LargeObjectRegistry::new(&mut short_arena, &mut regions, false, false);
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "short arena"
    );
    let mut odd_arena = [0u8; LARGE_FRAME_SIZE + 1];
    let result = LargeObjectRegistry::new(&mut odd_arena, &mut regions, false, false);
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "odd arena"
    );
    let mut sentinel_arena = [FILL_BYTE; ARENA_LEN];
    let mut fresh_regions = [LargeRegion::unused(); REGIONS];
    let registry = build_registry(&mut sentinel_arena, &mut fresh_regions, false, false);
    let whole_run = registry.state()[0];
    assert_eq!(whole_run.first_frame(), 0);
    assert_eq!(whole_run.frame_count(), FRAMES as u32);
    assert_eq!(whole_run.generation(), 0);
    assert!(
        !whole_run.is_allocated(),
        "one free run covers the whole arena"
    );
    let mut index = 1;
    while index < REGIONS {
        assert_eq!(
            registry.state()[index],
            LargeRegion::unused(),
            "entry {index}"
        );
        index += 1;
    }
    assert_eq!(registry.total_frames(), FRAMES as u64);
    assert_eq!(registry.live_frames(), Ok(0));
    assert_eq!(registry.free_frames(), Ok(FRAMES as u64));
    assert_eq!(registry.largest_free_run(), FRAMES as u64);
    assert_eq!(registry.fragmentation_frames(), Ok(0));
    assert_eq!(registry.live_regions(), 0);
    assert_eq!(registry.free_regions(), 1);
    let mut offset = 0;
    while offset < ARENA_LEN {
        assert_eq!(
            sentinel_arena[offset], FILL_BYTE,
            "construction must not write the arena"
        );
        offset += 1;
    }
}

// CEP:ID: MEM-c23
// CEP:WHAT: Refuses zero requests (ZeroSizedRequest), classable requests up to and exactly the size-class maximum (RequestTooSmall), and beyond-arena requests (LargeBackingExhausted) and overflow-shaped requests (Overflow); accepts the first large request and the whole-arena request; and every refusal leaves the region registry bit-for-bit unchanged.
// CEP:WHY: Guards the routing contract (design.md 4.3): classable requests never consume whole frames, impossible requests fail closed with the typed exhausted-backing refusal, and the checked ceiling arithmetic classifies absurd sizes instead of wrapping.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; 64-bit usize for the overflow-shaped request.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b35.
#[test]
fn test_large_routing_refusals() {
    let mut arena = [0u8; ARENA_LEN];
    let mut regions = [LargeRegion::unused(); REGIONS];
    let mut registry = build_registry(&mut arena, &mut regions, false, false);
    let before = snapshot(&registry);
    let result = registry.alloc(0);
    assert_eq!(result, Err(HeapError::ZeroSizedRequest), "zero request");
    let result = registry.alloc(1);
    assert_eq!(result, Err(HeapError::RequestTooSmall), "tiny request");
    let result = registry.alloc(SizeClassTable::MAX_CLASS_SIZE);
    assert_eq!(result, Err(HeapError::RequestTooSmall), "top class request");
    let result = registry.alloc(BEYOND_ARENA);
    assert_eq!(
        result,
        Err(HeapError::LargeBackingExhausted),
        "beyond-arena request"
    );
    let result = registry.alloc(usize::MAX);
    assert_eq!(
        result,
        Err(HeapError::Overflow),
        "overflow-shaped request must classify Overflow, not wrap"
    );
    assert_eq!(
        snapshot(&registry),
        before,
        "refusals must not mutate state"
    );
    let handle = registry.alloc(FIRST_LARGE).expect("first large request");
    assert_eq!(handle.region_index(), 0);
    assert_eq!(
        registry.live_frames(),
        Ok(1),
        "2049 bytes round to one frame"
    );
    registry.free(handle).expect("live handle must free");
    let handle = registry
        .alloc(WHOLE_ARENA - 1)
        .expect("whole-arena request fits");
    assert_eq!(handle.region_index(), 0, "exact-fit reuse of the freed run");
    assert_eq!(registry.live_frames(), Ok(FRAMES as u64));
    assert_eq!(registry.free_frames(), Ok(0));
    assert_eq!(registry.largest_free_run(), 0);
    assert_eq!(registry.fragmentation_frames(), Ok(0));
    let mut tiny_arena = [0u8; LARGE_FRAME_SIZE];
    let mut tiny_regions = [LargeRegion::unused(); 1];
    let mut tiny = build_registry(&mut tiny_arena, &mut tiny_regions, false, false);
    let exact_frame = tiny
        .alloc(ONE_FRAME)
        .expect("4096 bytes is exactly one frame");
    assert_eq!(tiny.live_frames(), Ok(1));
    let result = tiny.alloc(ONE_FRAME + 1);
    assert_eq!(
        result,
        Err(HeapError::LargeBackingExhausted),
        "two frames from a one-frame arena"
    );
    let result = tiny.alloc(TWO_FRAMES);
    assert_eq!(
        result,
        Err(HeapError::LargeBackingExhausted),
        "a two-frame request never fits a one-frame arena"
    );
    assert_eq!(tiny.live_regions(), 1, "exact whole-run fit needs no split");
    let _ = exact_frame;
}

// CEP:ID: MEM-c24
// CEP:WHAT: Pins the alloc/free lifecycle: first-fit split with a recorded remainder, exact-fit reuse with the advanced generation, whole-arena allocation with exact exhaustion one request later, the registry-full refusal when a split has no unused entry (while a whole-run exact fit still succeeds), interleaved fill to exact exhaustion, and the drain inverse.
// CEP:WHY: Guards the reuse and accounting obligations (design.md 4.3; CIV-REQ-006): the registry must reuse freed runs exactly, must never silently drop a split remainder, and must refuse typed when the backing or the registry is exhausted.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b34.
#[test]
fn test_large_alloc_free_lifecycle() {
    let mut arena = [0u8; ARENA_LEN];
    let mut regions = [LargeRegion::unused(); REGIONS];
    let mut registry = build_registry(&mut arena, &mut regions, false, false);
    let first = registry.alloc(FIRST_LARGE).expect("first allocation");
    assert_eq!(first.region_index(), 0);
    assert_eq!(registry.state()[0].first_frame(), 0);
    assert_eq!(registry.state()[0].frame_count(), 1);
    assert_eq!(
        registry.state()[1].frame_count(),
        FRAMES as u32 - 1,
        "remainder recorded"
    );
    assert_eq!(registry.state()[1].first_frame(), 1);
    registry.free(first).expect("live handle must free");
    let reused = registry
        .alloc(FIRST_LARGE)
        .expect("freed run must be reusable");
    assert_eq!(
        reused.region_index(),
        first.region_index(),
        "exact-fit reuse"
    );
    assert_eq!(
        reused.generation(),
        first.generation() + 1,
        "reuse carries the advanced generation"
    );
    registry.free(reused).expect("reuse handle must free");
    let whole = registry.alloc(WHOLE_ARENA).expect("whole-arena allocation");
    assert_eq!(registry.free_frames(), Ok(0));
    assert_eq!(registry.live_frames(), Ok(FRAMES as u64));
    assert_eq!(
        registry.alloc(FIRST_LARGE),
        Err(HeapError::LargeBackingExhausted),
        "exact exhaustion one request later"
    );
    registry.free(whole).expect("whole handle must free");
    let mut one_region_arena = [0u8; ARENA_LEN];
    let mut one_region = [LargeRegion::unused(); 1];
    let mut single = build_registry(&mut one_region_arena, &mut one_region, false, false);
    let before = snapshot_single(&single);
    let result = single.alloc(FIRST_LARGE);
    assert_eq!(
        result,
        Err(HeapError::LargeRegistryFull),
        "split with no unused entry must refuse typed"
    );
    assert_eq!(
        snapshot_single(&single),
        before,
        "registry-full refusal mutates nothing"
    );
    let whole = single
        .alloc(WHOLE_ARENA)
        .expect("whole-run exact fit needs no entry");
    assert_eq!(whole.region_index(), 0);
    let mut fill_arena = [0u8; ARENA_LEN];
    let mut fill_regions = [LargeRegion::unused(); REGIONS];
    let mut fill = build_registry(&mut fill_arena, &mut fill_regions, false, false);
    let mut handles = [LargeHandle::pack(0, 0); 4];
    let mut index = 0;
    while index < FRAMES {
        handles[index] = fill.alloc(ONE_FRAME).expect("single-frame allocation");
        index += 1;
    }
    assert_eq!(
        fill.free_frames(),
        Ok(0),
        "interleaved fill exhausts exactly"
    );
    assert_eq!(fill.live_regions(), 4);
    assert_eq!(
        fill.alloc(ONE_FRAME),
        Err(HeapError::LargeBackingExhausted),
        "exhausted registry refuses"
    );
    let mut drain = 0;
    while drain < FRAMES {
        fill.free(handles[drain])
            .expect("drain must free every handle");
        drain += 1;
    }
    assert_eq!(fill.live_frames(), Ok(0));
    assert_eq!(fill.free_regions(), 1, "drain coalesces to one run");
    assert_eq!(fill.free_frames(), Ok(FRAMES as u64));
    let again = fill
        .alloc(FIRST_LARGE)
        .expect("drained registry must allocate");
    fill.free(again).expect("free(alloc()) must succeed");
}

/// Snapshots a one-entry registry for the lifecycle matrix.
// CEP:WHAT: Snapshots the single-entry region registry.
// CEP:WHY: The registry-full transactionality check needs an owned copy.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function over the declared geometry.
// CEP:ASSUMES: The registry has exactly one entry.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-heap.
fn snapshot_single(registry: &LargeObjectRegistry) -> [LargeRegion; 1] {
    [registry.state()[0]]
}

// CEP:ID: MEM-c25
// CEP:WHAT: Pins coalescing and the external-fragmentation metric: single frees with no neighbors leave singleton runs, a freed run between two free runs merges both in one free call, interleaved live allocations produce exact stranded-frame counts (free frames minus the largest run), and the drain returns the arena to one maximal run with fragmentation zero.
// CEP:WHY: Guards the fragmentation-accounting obligation of CEP-104: the metric must name exactly the frames unreachable as one contiguous run, and coalescing must decay that metric as allocations drain (design.md 4.3).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b34.
#[test]
fn test_large_fragmentation_and_coalescing() {
    let mut arena = [0u8; ARENA_LEN];
    let mut regions = [LargeRegion::unused(); 5];
    let mut registry = build_registry(&mut arena, &mut regions[..], false, false);
    let a = registry.alloc(ONE_FRAME).expect("a");
    let b = registry.alloc(ONE_FRAME).expect("b");
    let c = registry.alloc(ONE_FRAME).expect("c");
    let d = registry.alloc(ONE_FRAME).expect("d");
    assert_eq!(registry.free_frames(), Ok(0));
    registry.free(b).expect("free b");
    assert_eq!(registry.free_regions(), 1, "singleton run after free b");
    assert_eq!(registry.free_frames(), Ok(1));
    assert_eq!(registry.largest_free_run(), 1);
    assert_eq!(registry.fragmentation_frames(), Ok(0));
    registry.free(a).expect("free a");
    assert_eq!(registry.free_regions(), 1, "a and b merge");
    assert_eq!(registry.free_frames(), Ok(2));
    assert_eq!(registry.largest_free_run(), 2);
    assert_eq!(registry.fragmentation_frames(), Ok(0));
    registry.free(d).expect("free d");
    assert_eq!(
        registry.free_frames(),
        Ok(3),
        "d is a singleton behind the live separator"
    );
    assert_eq!(
        registry.largest_free_run(),
        2,
        "the ab run stays the largest"
    );
    assert_eq!(
        registry.fragmentation_frames(),
        Ok(1),
        "d's frame is stranded"
    );
    registry.free(c).expect("free c merges both neighbors");
    assert_eq!(registry.free_regions(), 1, "drain coalesces to one run");
    assert_eq!(registry.free_frames(), Ok(FRAMES as u64));
    assert_eq!(registry.largest_free_run(), FRAMES as u64);
    assert_eq!(registry.fragmentation_frames(), Ok(0));
    let _ = c;
    let mut frag_arena = [0u8; ARENA_LEN];
    let mut frag_regions = [LargeRegion::unused(); 5];
    let mut frag = build_registry(&mut frag_arena, &mut frag_regions, false, false);
    let p = frag.alloc(ONE_FRAME).expect("p");
    let q = frag.alloc(ONE_FRAME).expect("q");
    let r = frag.alloc(ONE_FRAME).expect("r");
    let s = frag.alloc(ONE_FRAME).expect("s");
    frag.free(p).expect("free p");
    frag.free(r).expect("free r");
    assert_eq!(frag.free_frames(), Ok(2), "two singleton runs");
    assert_eq!(frag.largest_free_run(), 1);
    assert_eq!(
        frag.fragmentation_frames(),
        Ok(1),
        "one free frame is stranded behind the live separator"
    );
    assert_eq!(frag.free_regions(), 2);
    frag.free(q).expect("free q merges both neighbors");
    assert_eq!(
        frag.free_regions(),
        1,
        "a run between two free runs merges both in one call"
    );
    assert_eq!(frag.free_frames(), Ok(3));
    assert_eq!(frag.largest_free_run(), 3);
    assert_eq!(frag.fragmentation_frames(), Ok(0));
    frag.free(s).expect("free s");
    assert_eq!(frag.free_frames(), Ok(FRAMES as u64));
    assert_eq!(frag.fragmentation_frames(), Ok(0));
    let _ = s;
}

// CEP:ID: MEM-c26
// CEP:WHAT: Pins handle fail-closed: double free refused with SlotNotLive, stale handle after reuse refused with StaleHandle, forged raw values (end sentinel, out-of-range index, unused and free entries, wrong generation) refused on both free and region_mut with byte-identical registry state, region_mut returning the exact run byte range, the encoding round trip, and the zero-on-alloc and poison-on-free mode semantics over whole frame runs.
// CEP:WHY: Guards design.md 4.5 no-double-free and no-use-after-free at the frame granularity over the untrusted handle space (TM-3) and the security modes of design.md 1.3 applied to large objects.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the backing array outlives the registry via block scoping.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b35 over the full u64 space.
#[test]
fn test_large_handle_fail_closed() {
    let mut arena = [0u8; ARENA_LEN];
    let mut regions = [LargeRegion::unused(); REGIONS];
    let mut registry = build_registry(&mut arena, &mut regions, false, false);
    let live = registry.alloc(TWO_FRAMES).expect("live allocation");
    assert_eq!(
        registry.region_mut(live).expect("live handle").len(),
        TWO_FRAMES
    );
    let before = snapshot(&registry);
    let result = registry.free(LargeHandle::from_raw(u64::MAX));
    assert_eq!(result, Err(HeapError::InvalidSlot), "sentinel-shaped raw");
    for raw in FORGED_RAW {
        let forged = LargeHandle::from_raw(raw);
        let free_result = registry.free(forged);
        let access_result = registry.region_mut(forged);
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
    assert_eq!(
        snapshot(&registry),
        before,
        "forged handles must not mutate state"
    );
    let wrong_generation = LargeHandle::pack(live.region_index(), live.generation() + 1);
    assert_eq!(
        registry.free(wrong_generation),
        Err(HeapError::StaleHandle),
        "wrong generation refused"
    );
    registry.free(live).expect("live handle must free");
    assert_eq!(
        registry.free(live),
        Err(HeapError::SlotNotLive),
        "double free refused"
    );
    let stale = registry.alloc(TWO_FRAMES).expect("freed run is reusable");
    assert_eq!(
        registry.free(live),
        Err(HeapError::StaleHandle),
        "pre-reuse handle is stale"
    );
    assert_eq!(stale.region_index(), live.region_index());
    assert_eq!(stale.generation(), live.generation() + 1);
    assert_eq!(
        LargeHandle::from_raw(stale.as_raw()).as_raw(),
        stale.as_raw(),
        "encoding round trip"
    );
    let mut zero_arena = [FILL_BYTE; ARENA_LEN];
    let mut zero_regions = [LargeRegion::unused(); REGIONS];
    {
        let mut zeroed = build_registry(&mut zero_arena, &mut zero_regions, true, false);
        let handle = zeroed.alloc(ONE_FRAME).expect("zero-mode allocation");
        let bytes = zeroed.region_mut(handle).expect("live handle");
        assert!(
            bytes.iter().all(|byte| *byte == 0),
            "zero-on-alloc must clear the whole run"
        );
        bytes[0] = 0x5A;
    }
    let mut poison_arena = [0u8; ARENA_LEN];
    let mut poison_regions = [LargeRegion::unused(); REGIONS];
    {
        let mut poisoned = build_registry(&mut poison_arena, &mut poison_regions, false, true);
        let handle = poisoned.alloc(ONE_FRAME).expect("poison-mode allocation");
        let bytes = poisoned.region_mut(handle).expect("live handle");
        let mut offset = 0;
        while offset < bytes.len() {
            bytes[offset] = 0x5A;
            offset += 1;
        }
        poisoned.free(handle).expect("live handle must free");
    }
    let mut offset = 0;
    while offset < ONE_FRAME {
        assert_eq!(
            poison_arena[offset], POISON_BYTE,
            "poison-on-free must fill the whole run at offset {offset}"
        );
        offset += 1;
    }
    let mut off_arena = [FILL_BYTE; ARENA_LEN];
    let mut off_regions = [LargeRegion::unused(); REGIONS];
    {
        let mut off = build_registry(&mut off_arena, &mut off_regions, false, false);
        let handle = off.alloc(ONE_FRAME).expect("off-mode allocation");
        let bytes = off.region_mut(handle).expect("live handle");
        assert_eq!(bytes[0], FILL_BYTE, "prior contents surface with modes off");
    }
}

// CEP:ID: MEM-c38
// CEP:WHAT: Epoch monotonicity matrix (ticket CEP-156, the generation-reset-on-recycle ABA defect): an entry's live-epoch generations are strictly increasing across every recycling path — the predecessor-absorb retirement preserves the entry's generation (the retired entry carries gen+1, not zero), the split remainder inherits the recycled entry's generation (never zero), an exact-fit allocation over a recycled remainder stamps the preserved generation, a handle from any prior epoch of an entry is refused StaleHandle after the entry is recycled through both retirement paths, the multi-epoch sequence over one entry (surviving free path) advances one per free with every prior-epoch handle refused, and every refusal leaves the registry bit-identical.
// CEP:WHY: The per-entry no-reuse invariant is the whole ABA-freedom argument behind the large-handle encoding: if retirement or split recycling reset an entry's generation to zero, a handle from an earlier epoch of that entry would validate against a later epoch (use-after-free of another object's frame run); the defect was found by the round-2 review of the CEP-104 increment and this matrix is its regression evidence (standards 61.3, one matrix per confirmed bug).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the 4-frame, 4-entry standard geometry; the u32 wrap corner (generations near 2^32) is the documented TM-3 residual and is not host-reachable.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harnesses MEM-b34 and MEM-b35.
#[test]
fn test_large_epoch_monotonicity() {
    // Predecessor-absorb retirement preserves the generation, the split
    // remainder inherits it, and the exact-fit reuse of the recycled
    // remainder stamps it: the stale handle of the absorbed epoch must
    // never validate again.
    let mut arena = [FILL_BYTE; ARENA_LEN];
    let mut regions = [LargeRegion::unused(); REGIONS];
    let mut registry = build_registry(&mut arena, &mut regions, false, false);
    let first = registry.alloc(ONE_FRAME).expect("split the whole run");
    assert_eq!((first.region_index(), first.generation()), (0, 0));
    let second = registry.alloc(TWO_FRAMES).expect("split the three-run");
    assert_eq!((second.region_index(), second.generation()), (1, 0));
    registry.free(first).expect("free the low run");
    registry
        .free(second)
        .expect("free the middle run (predecessor absorbs)");
    let retired = registry.state()[1];
    assert_eq!(
        (
            retired.first_frame(),
            retired.frame_count(),
            retired.is_allocated()
        ),
        (0, 0, false),
        "the absorbed entry records no run"
    );
    assert_eq!(
        retired.generation(),
        1,
        "retirement preserves the advanced generation (the CEP-156 defect reset it to zero)"
    );
    let split_again = registry.alloc(TWO_FRAMES).expect("split the coalesced run");
    assert_eq!(split_again.region_index(), 0);
    let remainder = registry.state()[1];
    assert_eq!(
        (remainder.first_frame(), remainder.frame_count()),
        (2, 2),
        "the recycled entry holds the split remainder"
    );
    assert_eq!(
        remainder.generation(),
        1,
        "the split remainder inherits the recycled entry's generation, never zero"
    );
    let recycled = registry
        .alloc(TWO_FRAMES)
        .expect("exact fit over the recycled remainder");
    assert_eq!(
        (recycled.region_index(), recycled.generation()),
        (1, 1),
        "the recycled epoch stamps the preserved generation"
    );
    let before = snapshot(&registry);
    let stale = registry.region_mut(second);
    assert_eq!(
        stale.map(|bytes| bytes.len()),
        Err(HeapError::StaleHandle).map(|()| 0),
        "the absorbed epoch's handle is stale after entry recycling"
    );
    assert_eq!(
        snapshot(&registry),
        before,
        "the stale-handle refusal leaves the registry bit-identical"
    );
    let stale_free = registry.free(second);
    assert_eq!(stale_free, Err(HeapError::StaleHandle));
    registry.free(recycled).expect("free the recycled epoch");
    registry.free(split_again).expect("drain");

    // Multi-epoch monotone sequence over one surviving entry: the
    // generation advances exactly one per free and every prior-epoch
    // handle is refused.
    let mut arena = [FILL_BYTE; ARENA_LEN];
    let mut regions = [LargeRegion::unused(); REGIONS];
    let mut registry = build_registry(&mut arena, &mut regions, false, false);
    let mut prior: Option<LargeHandle> = None;
    let mut expected_generation = 0u32;
    let mut epoch = 0;
    while epoch < 4 {
        let handle = registry.alloc(ONE_FRAME).expect("re-alloc the first frame");
        assert_eq!(
            (handle.region_index(), handle.generation()),
            (0, expected_generation)
        );
        if let Some(old) = prior {
            let refused = registry.region_mut(old);
            assert_eq!(
                refused.map(|bytes| bytes.len()),
                Err(HeapError::StaleHandle).map(|()| 0),
                "epoch {epoch}: the prior epoch's handle is stale"
            );
        }
        registry.free(handle).expect("free the epoch");
        prior = Some(handle);
        expected_generation = expected_generation.wrapping_add(1);
        epoch += 1;
    }

    // Successor-absorb path: the freed entry survives with the advanced
    // generation and the next epoch of the same entry continues from it.
    let mut arena = [FILL_BYTE; ARENA_LEN];
    let mut regions = [LargeRegion::unused(); REGIONS];
    let mut registry = build_registry(&mut arena, &mut regions, false, false);
    let low = registry.alloc(ONE_FRAME).expect("occupy the low frame");
    let high = registry
        .alloc(THREE_FRAMES_REQUEST)
        .expect("occupy the high frames");
    registry
        .free(low)
        .expect("free the low run (survivor, no predecessor)");
    registry
        .free(high)
        .expect("free the high run (absorbed into the low survivor)");
    let survivor = registry.state()[0];
    assert_eq!((survivor.frame_count(), survivor.generation()), (4, 1));
    let whole = registry
        .alloc(WHOLE_ARENA)
        .expect("exact fit over the coalesced run");
    assert_eq!(
        (whole.region_index(), whole.generation()),
        (0, 1),
        "the survivor's next epoch continues the advanced generation"
    );
    let refused = registry.region_mut(low);
    assert_eq!(
        refused.map(|bytes| bytes.len()),
        Err(HeapError::StaleHandle).map(|()| 0),
        "the survivor's prior-epoch handle is stale"
    );
}
