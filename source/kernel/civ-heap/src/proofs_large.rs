// CEP:FILE: source/kernel/civ-heap/src/proofs_large.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the large-object registry (ticket CEP-104): MEM-b34 pins the frame partition invariant (every frame covered exactly once by allocated and free runs, no two free runs adjacent, the accounting sums conserving) plus the alloc/free inverse and full coalescing over bounded symbolic requests; MEM-b35 pins handle fail-closed over the full u64 handle space and the exact request-classification refusals (zero, below-threshold, beyond-arena) with transactional state.
// CEP:WHY: design.md 4.3 large-object allocator obligations (whole-frame carving, reuse, fragmentation accounting) and design.md 4.5 obligations (no double free, no use-after-free) must be discharged mechanically over the untrusted request and handle spaces (standards 54.1 FV prime law), not by review comments.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the proof run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: a 4-frame arena (16384 bytes) with a 3-entry registry and both security modes off (the mode write-bounds path is the slab's MEM-b10 obligation and the large-object fill path is unit-pinned on the host); symbolic requests are assumed into the 2049..=16384 and 2049..=8192 windows; the handle space is the full u64. Per-harness unwind bounds are declared via #[kani::unwind]. Bounds are recorded in verification/proof-registry.json.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: recorded cargo kani run 2026-12-03 (kani 0.68.0/CBMC 6.11.0): MEM-b34 VERIFIED, MEM-b35 VERIFIED after the Overflow-arm and unwind repairs the first run disclosed (logs in verification/evidence/kani/); registry entries MEM-b34 and MEM-b35.
// CEP:SECURITY: Harnesses model adversarial inputs with kani::any over the full u64 handle space and symbolic request sizes where the threat model (security/threat_model.md TM-2, TM-3) declares untrusted inputs.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-heap
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: 4-frame arena, 3-entry registry, at most two symbolic allocations per harness, security modes off; the 2^32 generation-wrap residual and the zero/poison fill write-bounds are outside this model by construction and are covered by the checked arithmetic, the host unit matrix, and the slab's MEM-b10 harness respectively; unbounded universality is not claimed and is the declared FV-1 gap.
// CEP:FV-AXIOMS: none
//! Large-object registry harnesses.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::classes::SizeClassTable;
use crate::error::HeapError;
use crate::large_object::{LargeHandle, LargeObjectRegistry, LargeRegion, LARGE_FRAME_SIZE};

/// Frames in the proof arena.
const LP_FRAMES: u64 = 4;
/// Proof arena length in bytes.
const LP_ARENA: usize = LARGE_FRAME_SIZE * LP_FRAMES as usize;
/// Proof registry capacity in entries.
const LP_REGIONS: usize = 3;
/// Largest request served by the first symbolic allocation (two frames).
const LP_FIRST_MAX: usize = 2 * LARGE_FRAME_SIZE;

/// Frames needed to cover a request (harness-side recomputation).
fn lp_frames_needed(request: usize) -> u64 {
    ((request as u64) + (LARGE_FRAME_SIZE as u64 - 1)) / LARGE_FRAME_SIZE as u64
}

/// Asserts the frame partition invariant: three-state discipline, every
/// frame covered by exactly one run, no two free runs adjacent, and the
/// accounting sums conserving.
// CEP:WHAT: Walks the region registry asserting the partition invariant and the accounting conservation.
// CEP:WHY: The partition invariant is what makes the alloc scans and the coalescing merges sound; the walker is the mechanical witness that no bounded operation sequence breaks it.
// CEP:STATUS: complete
// CEP:FAILURE: A violated assertion aborts the harness with a counterexample.
// CEP:ASSUMES: The registry has LP_FRAMES frames and LP_REGIONS entries.
// CEP:COST: O(registry^2) in the adjacency check; 9 comparisons.
// CEP:EVIDENCE: Kani harnesses MEM-b34 and MEM-b35.
// CEP:ID: MEM-b34h
fn lp_assert_partition(registry: &LargeObjectRegistry) {
    let mut covered = 0u32;
    let mut live_sum = 0u64;
    let mut index = 0;
    while index < registry.regions.len() {
        let region = registry.regions[index];
        if region.allocated {
            assert!(region.frame_count > 0, "allocated entry records no run");
        }
        if region.allocated || region.is_free() {
            let end = (region.first_frame as u64) + (region.frame_count as u64);
            assert!(end <= LP_FRAMES, "run escapes the arena");
            let mut frame = region.first_frame as u64;
            while frame < end {
                let bit = 1u32 << frame;
                assert_eq!(covered & bit, 0, "frame covered by two runs");
                covered |= bit;
                frame += 1;
            }
            if region.allocated {
                live_sum += region.frame_count as u64;
            }
        }
        index += 1;
    }
    let expected_cover = (1u32 << LP_FRAMES) - 1;
    assert_eq!(covered, expected_cover, "every frame covered exactly once");
    assert_eq!(
        live_sum,
        registry.live_frames().unwrap(),
        "live sum equals the allocated scan"
    );
    assert_eq!(
        registry.total_frames() - live_sum,
        registry.free_frames().unwrap(),
        "free frames conserve"
    );
    let mut outer = 0;
    while outer < registry.regions.len() {
        if registry.regions[outer].is_free() {
            let mut inner = 0;
            while inner < registry.regions.len() {
                if inner != outer && registry.regions[inner].is_free() {
                    let a = registry.regions[outer];
                    let b = registry.regions[inner];
                    assert!(
                        (a.first_frame as u64) + (a.frame_count as u64) != b.first_frame as u64,
                        "two free runs are adjacent"
                    );
                    assert!(
                        (b.first_frame as u64) + (b.frame_count as u64) != a.first_frame as u64,
                        "two free runs are adjacent"
                    );
                }
                inner += 1;
            }
        }
        outer += 1;
    }
}

/// Harness: bounded symbolic allocations over the 4-frame registry; the
/// partition invariant holds after every operation, the frame sums match
/// the independently recomputed needed counts, and freeing every live
/// handle coalesces the arena back to exactly one free run covering all
/// frames (free(alloc()) as the drain inverse).
///
/// Model bound: 4 frames, 3 registry entries, two symbolic requests
/// (first in 2049..=8192, second in 2049..=16384), modes off.
// CEP:ID: MEM-b34
// CEP:WHAT: Frame partition invariant, accounting conservation, and the coalescing drain inverse over bounded symbolic large-object requests.
// CEP:WHY: Discharges the design.md 4.3 large-object obligations for the bounded model: whole-frame carving conserves frames, exhaustion is exact, and freed runs coalesce so the arena returns to one maximal free run.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: VERIFIED on the recorded 2026-12-03 cargo kani run (log in verification/evidence/kani/civ-heap-proof_large_partition_and_inverse.log); registry MEM-b34.
#[kani::proof]
#[kani::unwind(16)]
fn proof_large_partition_and_inverse() {
    let mut arena = [0u8; LP_ARENA];
    let mut regions = [LargeRegion::unused(); LP_REGIONS];
    let mut registry = LargeObjectRegistry::new(&mut arena, &mut regions, false, false).unwrap();
    lp_assert_partition(&registry);
    assert_eq!(registry.free_frames().unwrap(), LP_FRAMES);
    assert_eq!(registry.largest_free_run(), LP_FRAMES);
    assert_eq!(registry.fragmentation_frames().unwrap(), 0);
    let first_request: usize = kani::any();
    kani::assume(first_request > SizeClassTable::MAX_CLASS_SIZE);
    kani::assume(first_request <= LP_FIRST_MAX);
    let needed_a = lp_frames_needed(first_request);
    let handle_a = registry.alloc(first_request).unwrap();
    assert_eq!(registry.live_frames().unwrap(), needed_a);
    assert_eq!(
        registry.total_frames() - needed_a,
        registry.free_frames().unwrap()
    );
    lp_assert_partition(&registry);
    let second_request: usize = kani::any();
    kani::assume(second_request > SizeClassTable::MAX_CLASS_SIZE);
    kani::assume(second_request <= LP_ARENA);
    let needed_b = lp_frames_needed(second_request);
    match registry.alloc(second_request) {
        Ok(handle_b) => {
            assert!(
                needed_b <= LP_FRAMES - needed_a,
                "acceptance requires a fitting run"
            );
            assert_eq!(
                registry.live_frames().unwrap(),
                needed_a + needed_b,
                "frame accounting after the second allocation"
            );
            lp_assert_partition(&registry);
            registry.free(handle_a).unwrap();
            lp_assert_partition(&registry);
            registry.free(handle_b).unwrap();
            assert_eq!(registry.live_frames().unwrap(), 0);
            assert_eq!(registry.free_frames().unwrap(), LP_FRAMES);
            assert_eq!(registry.largest_free_run(), LP_FRAMES);
            assert_eq!(registry.free_regions(), 1, "drain must coalesce to one run");
            assert_eq!(registry.fragmentation_frames().unwrap(), 0);
            lp_assert_partition(&registry);
            let again = registry.alloc(SizeClassTable::MAX_CLASS_SIZE + 1).unwrap();
            registry.free(again).unwrap();
            assert_eq!(registry.free_frames().unwrap(), LP_FRAMES);
            lp_assert_partition(&registry);
        }
        Err(err) => {
            assert!(
                matches!(err, HeapError::LargeBackingExhausted),
                "refusal must be exhausted backing: {err:?}"
            );
            assert!(
                needed_b > LP_FRAMES - needed_a,
                "exhaustion must be exact (no fitting run)"
            );
            assert_eq!(registry.live_frames().unwrap(), needed_a);
            lp_assert_partition(&registry);
            registry.free(handle_a).unwrap();
            assert_eq!(registry.free_frames().unwrap(), LP_FRAMES);
            assert_eq!(
                registry.free_regions(),
                1,
                "coalescing must restore one run"
            );
            lp_assert_partition(&registry);
            let again = registry.alloc(SizeClassTable::MAX_CLASS_SIZE + 1).unwrap();
            registry.free(again).unwrap();
            lp_assert_partition(&registry);
        }
    }
}

/// Harness: any u64 handle presented to free and region_mut either
/// matches the one live region (Ok) or fails closed with a typed error
/// and no state mutation; the request classifications are exact (zero,
/// below-threshold, beyond-arena) and leave state unchanged.
///
/// Model bound: 4 frames, 3 registry entries, one live allocation;
/// handle input spans the full u64 range (threat model TM-2, TM-3).
// CEP:ID: MEM-b35
// CEP:WHAT: Large-handle fail-closed over the full u64 space for both the free path and the access path, with exact request-classification refusals.
// CEP:WHY: Discharges the no-double-free and no-use-after-free obligations over the full untrusted handle space at the frame granularity (design.md 4.5; threat model TM-3) and pins that misuse of the routing surface (classable or impossible requests) is refused transactionally.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: VERIFIED on the recorded 2026-12-03 cargo kani run (log in verification/evidence/kani/civ-heap-proof_large_handle_fail_closed.log); registry MEM-b35.
#[kani::proof]
#[kani::unwind(64)]
fn proof_large_handle_fail_closed() {
    let mut arena = [0u8; LP_ARENA];
    let mut regions = [LargeRegion::unused(); LP_REGIONS];
    let mut registry = LargeObjectRegistry::new(&mut arena, &mut regions, false, false).unwrap();
    let live_handle = registry.alloc(SizeClassTable::MAX_CLASS_SIZE + 1).unwrap();
    let before: [LargeRegion; LP_REGIONS] = [
        registry.regions[0],
        registry.regions[1],
        registry.regions[2],
    ];
    let raw: u64 = kani::any();
    let handle = LargeHandle::from_raw(raw);
    match registry.free(handle) {
        Ok(()) => {
            assert_eq!(raw, live_handle.as_raw(), "only the live handle may free");
            assert_eq!(
                registry.regions[live_handle.region_index() as usize].generation(),
                before[live_handle.region_index() as usize].generation() + 1,
                "free must advance the generation"
            );
            match registry.free(handle) {
                Ok(()) => panic!("double free accepted"),
                Err(err) => assert!(
                    matches!(err, HeapError::SlotNotLive),
                    "double free must classify SlotNotLive: {err:?}"
                ),
            }
        }
        Err(err) => {
            assert!(
                matches!(
                    err,
                    HeapError::InvalidSlot | HeapError::SlotNotLive | HeapError::StaleHandle
                ),
                "free must fail closed with a typed error: {err:?}"
            );
            let after: [LargeRegion; LP_REGIONS] = [
                registry.regions[0],
                registry.regions[1],
                registry.regions[2],
            ];
            assert_eq!(after, before, "rejected free must not mutate state");
        }
    }
    match registry.region_mut(handle) {
        Ok(bytes) => {
            assert_eq!(raw, live_handle.as_raw(), "only the live handle may access");
            assert_eq!(bytes.len(), LARGE_FRAME_SIZE);
        }
        Err(err) => assert!(
            matches!(
                err,
                HeapError::InvalidSlot | HeapError::SlotNotLive | HeapError::StaleHandle
            ),
            "access must fail closed with a typed error: {err:?}"
        ),
    }
    let settled: [LargeRegion; LP_REGIONS] = [
        registry.regions[0],
        registry.regions[1],
        registry.regions[2],
    ];
    let request: usize = kani::any();
    let mut mutated = false;
    match registry.alloc(request) {
        Ok(second) => {
            assert!(request > SizeClassTable::MAX_CLASS_SIZE);
            assert!(request <= LP_ARENA);
            registry.free(second).unwrap();
            mutated = true;
        }
        Err(HeapError::ZeroSizedRequest) => assert_eq!(request, 0),
        Err(HeapError::RequestTooSmall) => {
            assert!(request > 0 && request <= SizeClassTable::MAX_CLASS_SIZE)
        }
        Err(HeapError::LargeBackingExhausted) => {
            assert!(
                request > LP_ARENA || lp_frames_needed(request) > registry.free_frames().unwrap()
            )
        }
        Err(HeapError::Overflow) => assert!(
            (request as u64)
                .checked_add(LARGE_FRAME_SIZE as u64 - 1)
                .map_or(true, |widened| {
                    widened / LARGE_FRAME_SIZE as u64 > u32::MAX as u64
                }),
            "overflow requires a domain-exceeding widened request or frame count"
        ),
        Err(HeapError::LargeRegistryFull) => {
            // With at most one live region and at least one unused region
            // slot, the three-entry registry cannot be full; kani proved
            // this arm unreachable over the whole symbolic request space.
            unreachable!("the three-entry registry is never full in this state");
        }
        Err(other) => panic!("unexpected classification: {other:?}"),
    }
    lp_assert_partition(&registry);
    if !mutated {
        let after: [LargeRegion; LP_REGIONS] = [
            registry.regions[0],
            registry.regions[1],
            registry.regions[2],
        ];
        assert_eq!(
            after, settled,
            "refused request classification must leave state unchanged"
        );
    }
}
