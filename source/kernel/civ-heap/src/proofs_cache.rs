// CEP:FILE: source/kernel/civ-heap/src/proofs_cache.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the per-class front end (ticket CEP-106): MEM-b37 pins the routing exactness (every symbolic request classifies to the minimal covering class, the disabled-class and class-full failures are exact) and the aggregate accounting invariants (live plus free equals capacity per class and in total) after every bounded interleaving step; MEM-b38 pins construction fail-closed over symbolic per-class capacities and slice lengths with a no-write sentinel; MEM-b39 pins the widened slab geometry boundaries (the 8-byte floor and the 2048-byte ceiling) over symbolic object sizes at both edges.
// CEP:WHY: design.md 4.3 size-class allocator obligations (exact routing, aggregate memory statistics, per-class slab ownership) and the CEP-106 fail-closed scope (class-full and front-end-capacity conditions) must be discharged mechanically over symbolic inputs (standards 54.1), and the geometry widening that made all nine classes slab-backed must have its new boundaries machine-checked rather than assumed.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the proof run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded models: MEM-b37 uses a 3-class front end (classes 0..2 with two slots each, classes 3..8 disabled; 112-byte arena, 6 metadata entries) over at most 4 nondeterministic steps with symbolic requests up to 2048 bytes and a 6-cell ticket tracker; MEM-b38 uses symbolic capacities 0..=2 for classes 0..2 (fixed zero otherwise), symbolic arena use length at most 113, and symbolic metadata use length at most 7; MEM-b39 uses capacity 1 with symbolic object size at the floor edge (0..=24) or the ceiling edge (2040..=2056) and symbolic use lengths within a 2056-byte arena. Per-harness unwind bounds are declared via #[kani::unwind]. Bounds are recorded in verification/proof-registry.json.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: recorded cargo kani attempt 2026-12-03 (kani 0.68.0/CBMC 6.11.0): MEM-b37, MEM-b38, and MEM-b39 all hit CBMC out-of-memory in the 2 vCPU class recording environment during the solving phase and are recorded as resource-limited honest non-claims, never passes (logs in verification/evidence/kani/); registry entries MEM-b37, MEM-b38, MEM-b39.
// CEP:SECURITY: Requests and tickets are untrusted (security/threat_model.md TM-2, TM-3); the harnesses model the adversarial classification space symbolically.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-heap
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: three enabled classes, at most 4 interleaving steps, capacity bounds at most 2, geometry edges within 24 and 2056 bytes; longer interleavings, the full nine-class geometry, and the security-mode write bounds (the slab's MEM-b10 obligation) are outside this model by construction and covered by the host unit matrix; unbounded universality is not claimed and is the declared FV-1 gap.
// CEP:FV-AXIOMS: none
//! Front-end harnesses.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::cache::CacheFrontEnd;
use crate::classes::SizeClassTable;
use crate::config::SlabConfig;
use crate::error::HeapError;
use crate::slab::{Slab, SlotMeta};

/// Enabled classes in the routing harness (classes 0..2).
const CP_CLASSES: usize = 3;
/// Slots per enabled class in the routing harness.
const CP_SLOTS: usize = 2;
/// Ticket tracker cells (one per enabled slot).
const CP_TRACKER: usize = CP_CLASSES * CP_SLOTS;
/// Routing harness arena length (8*2 + 16*2 + 32*2).
const CP_ARENA: usize = 112;
/// Routing harness metadata length (2 slots per class).
const CP_META: usize = CP_CLASSES * CP_SLOTS;
/// Interleaving step bound of the routing harness.
const CP_STEPS: usize = 4;
/// Construction harness arena bound (8*2 + 16*2 + 32*2 + 1).
const CP_BUILD_ARENA: usize = 113;
/// Construction harness metadata bound (6 + 1).
const CP_BUILD_META: usize = 7;
/// Geometry harness arena length.
const CP_GEO_ARENA: usize = 2056;
/// Geometry harness sentinel byte.
const CP_SENTINEL: u8 = 0x5A;

/// Harness: bounded interleavings of front-end alloc and free over
/// symbolic requests; every request classifies exactly (zero refused,
/// each 1..=32 request routed to the minimal covering enabled class,
/// 33..=2048 refused Exhausted because the serving class is disabled),
/// acceptance is exact against the harness's own per-class mirror,
/// tickets carry the expected class, and the aggregate accounting
/// invariant (live plus free equals capacity, per class and in total)
/// holds after every step.
///
/// Model bound: 3 enabled classes of 2 slots, 4 steps, requests
/// 0..=2048.
// CEP:ID: MEM-b37
// CEP:WHAT: Front-end routing exactness and aggregate accounting conservation over bounded symbolic interleavings.
// CEP:WHY: Discharges the design.md 4.3 size-class routing contract and the CEP-106 accounting obligation for the bounded model: the classification is exact (no request silently clamps to a smaller class or leaks into a disabled one), class-full failures are exact, and the aggregate statistic conserves after every operation.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: RUN RESOURCE-LIMITED on the recorded 2026-12-03 attempt (CBMC 6.11.0 out of memory in the 2 vCPU class recording environment during the solving phase; log in verification/evidence/kani/civ-heap-proof_frontend_routing_and_accounting.log); an honest non-claim, never a pass; registry MEM-b37.
#[kani::proof]
#[kani::unwind(16)]
fn proof_frontend_routing_and_accounting() {
    let mut arena = [0u8; CP_ARENA];
    let mut meta = [SlotMeta::empty(); CP_META];
    let capacities = [2u32, 2, 2, 0, 0, 0, 0, 0, 0];
    let mut front = CacheFrontEnd::new(&mut arena, &mut meta, &capacities, true, false).unwrap();
    let mut live = [0u64; CP_CLASSES];
    let mut tracker: [Option<crate::cache::HeapTicket>; CP_TRACKER] = [None; CP_TRACKER];
    let mut step = 0;
    while step < CP_STEPS {
        let operation: u8 = kani::any();
        if operation & 1 == 0 {
            let request: usize = kani::any();
            kani::assume(request >= 1);
            kani::assume(request <= SizeClassTable::MAX_CLASS_SIZE);
            let class = SizeClassTable::class_index_for_size(request).unwrap();
            let expected_ok =
                (class as usize) < CP_CLASSES && live[class as usize] < CP_SLOTS as u64;
            match front.alloc(request) {
                Ok(ticket) => {
                    assert!(expected_ok, "acceptance requires class capacity");
                    assert_eq!(ticket.class(), class, "minimal covering class routing");
                    let slot = ticket.handle().slot_index() as usize;
                    assert!(slot < CP_SLOTS, "slot index within the class slab");
                    live[class as usize] += 1;
                    let mut cell = 0;
                    while cell < CP_TRACKER {
                        if tracker[cell].is_none() {
                            tracker[cell] = Some(ticket);
                            break;
                        }
                        cell += 1;
                    }
                }
                Err(err) => {
                    assert!(
                        !expected_ok && matches!(err, HeapError::Exhausted),
                        "the only routing refusal is exact class-full: {err:?}"
                    );
                }
            }
        } else {
            let pick: usize = kani::any();
            kani::assume(pick < CP_TRACKER);
            if let Some(ticket) = tracker[pick] {
                assert!(front.free(ticket).is_ok(), "tracked live ticket must free");
                live[ticket.class() as usize] -= 1;
                tracker[pick] = None;
            }
        }
        let stats = front.stats().unwrap();
        let mut live_total = 0u64;
        let mut class_index = 0;
        while class_index < CP_CLASSES {
            let class_stats = front.class_stats(class_index as u32).unwrap();
            assert_eq!(
                class_stats.live(),
                live[class_index],
                "per-class mirror agreement"
            );
            assert_eq!(
                class_stats.live() + class_stats.free(),
                class_stats.capacity()
            );
            live_total += class_stats.live();
            class_index += 1;
        }
        assert_eq!(
            stats.live(),
            live_total,
            "aggregate live equals the class sum"
        );
        assert_eq!(stats.live() + stats.free(), stats.capacity());
        assert!(stats.fragmented_free() <= stats.free());
        let mut cell = 0;
        while cell < CP_TRACKER {
            if let Some(ticket) = tracker[cell] {
                let mut other = cell + 1;
                while other < CP_TRACKER {
                    if let Some(other_ticket) = tracker[other] {
                        assert!(
                            ticket.class() != other_ticket.class()
                                || ticket.handle().slot_index()
                                    != other_ticket.handle().slot_index(),
                            "two live tickets share one slot"
                        );
                    }
                    other += 1;
                }
            }
            cell += 1;
        }
        step += 1;
    }
    assert!(matches!(
        front.alloc(SizeClassTable::MAX_CLASS_SIZE + 1),
        Err(HeapError::RequestTooLarge)
    ));
}

/// Harness: front-end construction accepts exactly the structurally
/// valid capacity tables and slice lengths and rejects everything else
/// without writing.
///
/// Model bound: symbolic capacities 0..=2 for classes 0..2 (fixed zero
/// for classes 3..8), arena use length at most 113, metadata use length
/// at most 7.
// CEP:ID: MEM-b38
// CEP:WHAT: Front-end construction fail-closed over symbolic capacities and slice lengths with the no-write sentinel.
// CEP:WHY: Discharges the CEP-106 fail-closed scope (front-end-capacity conditions): the carvable sums are exact (no slack), the all-disabled table is refused, and a rejected construction writes nothing (TM-1/TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: RUN RESOURCE-LIMITED on the recorded 2026-12-03 attempt (CBMC 6.11.0 out of memory in the 2 vCPU class recording environment during the solving phase; log in verification/evidence/kani/civ-heap-proof_frontend_construction_fail_closed.log); an honest non-claim, never a pass; registry MEM-b38.
#[kani::proof]
#[kani::unwind(16)]
fn proof_frontend_construction_fail_closed() {
    let cap0: u32 = kani::any();
    kani::assume(cap0 <= 2);
    let cap1: u32 = kani::any();
    kani::assume(cap1 <= 2);
    let cap2: u32 = kani::any();
    kani::assume(cap2 <= 2);
    let use_len: usize = kani::any();
    kani::assume(use_len <= CP_BUILD_ARENA);
    let use_meta: usize = kani::any();
    kani::assume(use_meta <= CP_BUILD_META);
    let mut arena = [0u8; CP_BUILD_ARENA];
    let mut meta = [SlotMeta::empty(); CP_BUILD_META];
    arena[0] = CP_SENTINEL;
    let capacities = [cap0, cap1, cap2, 0, 0, 0, 0, 0, 0];
    let result = CacheFrontEnd::new(
        &mut arena[..use_len],
        &mut meta[..use_meta],
        &capacities,
        false,
        false,
    );
    let required_len = 8 * cap0 as usize + 16 * cap1 as usize + 32 * cap2 as usize;
    let required_meta = cap0 as usize + cap1 as usize + cap2 as usize;
    let any_enabled = cap0 > 0 || cap1 > 0 || cap2 > 0;
    let expected_ok = any_enabled && use_len == required_len && use_meta == required_meta;
    assert_eq!(
        result.is_ok(),
        expected_ok,
        "construction must fail closed exactly on structural violations"
    );
    match result {
        Ok(front) => {
            assert_eq!(front.class_stats(0).unwrap().capacity(), cap0 as u64);
            assert_eq!(front.class_stats(1).unwrap().capacity(), cap1 as u64);
            assert_eq!(front.class_stats(2).unwrap().capacity(), cap2 as u64);
            assert_eq!(front.class_stats(3).unwrap().capacity(), 0);
            let stats = front.stats().unwrap();
            assert_eq!(stats.live(), 0);
            assert_eq!(stats.capacity(), required_meta as u64);
            assert_eq!(stats.free(), stats.capacity());
        }
        Err(_rejection) => {
            assert_eq!(
                arena[0], CP_SENTINEL,
                "rejected construction must not write the arena"
            );
        }
    }
}

/// Harness: slab construction accepts exactly the aligned object sizes
/// in 8..=2048 with the exact backing and metadata lengths at the new
/// geometry edges, and rejects everything else without writing.
///
/// Model bound: capacity 1, symbolic object size at the floor edge
/// (0..=24) or the ceiling edge (2040..=2056), symbolic use lengths
/// within a 2056-byte arena and one metadata entry.
// CEP:ID: MEM-b39
// CEP:WHAT: Slab geometry boundary fail-closed at the widened 8..=2048 object-size range.
// CEP:WHY: The CEP-106 geometry widening (every class size from 8 to 2048 must be slab-backable) changed the configuration domain; this harness machine-checks the new boundaries that MEM-b11's declared bound does not cover.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: RUN RESOURCE-LIMITED on the recorded 2026-12-03 attempt (CBMC 6.11.0 out of memory in the 2 vCPU class recording environment during the solving phase; log in verification/evidence/kani/civ-heap-proof_slab_geometry_boundaries.log); an honest non-claim, never a pass; registry MEM-b39.
#[kani::proof]
#[kani::unwind(16)]
fn proof_slab_geometry_boundaries() {
    let floor_edge: bool = kani::any();
    let object_size: usize = kani::any();
    if floor_edge {
        kani::assume(object_size <= 24);
    } else {
        kani::assume(object_size >= 2040 && object_size <= CP_GEO_ARENA);
    }
    let use_len: usize = kani::any();
    kani::assume(use_len <= CP_GEO_ARENA);
    let use_meta: usize = kani::any();
    kani::assume(use_meta <= 1);
    let mut arena = [0u8; CP_GEO_ARENA];
    let mut meta = [SlotMeta::empty(); 1];
    arena[0] = CP_SENTINEL;
    let config = SlabConfig::new(object_size, 1, false, false);
    let result = match config {
        Ok(config) => Slab::new(&config, &mut arena[..use_len], &mut meta[..use_meta]),
        Err(err) => Err(err),
    };
    let aligned = object_size.is_multiple_of(SlabConfig::ALIGNMENT);
    let size_ok =
        object_size >= SlabConfig::MIN_OBJECT_SIZE && object_size <= SlabConfig::MAX_OBJECT_SIZE;
    let expected_ok = aligned && size_ok && use_len == object_size && use_meta == 1;
    assert_eq!(
        result.is_ok(),
        expected_ok,
        "construction must fail closed exactly on structural violations"
    );
    match result {
        Ok(slab) => {
            assert_eq!(slab.live_count(), 0);
            assert_eq!(slab.free_count(), slab.capacity());
            assert_eq!(slab.state().1, Some(0));
        }
        Err(_rejection) => {
            assert_eq!(
                arena[0], CP_SENTINEL,
                "rejected construction must not write the backing store"
            );
        }
    }
}
