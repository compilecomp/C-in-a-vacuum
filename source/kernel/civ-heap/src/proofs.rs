// CEP:FILE: source/kernel/civ-heap/src/proofs.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the kernel heap slab core (shared model constants and trackers plus the alloc/free inverse with live-handle uniqueness, exact exhaustion with exact slot reuse, and fail-closed handle validation over the full u64 space); the structural-integrity and construction harnesses live in proofs_integrity.rs and the size-class harness in proofs_classes.rs.
// CEP:WHY: design.md 4.5 obligations (no double free, no use-after-free, allocation uniqueness, panic freedom over untrusted inputs) must be discharged mechanically, not by review comments (standards 54.1 FV prime law).
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the proof run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: proof slabs hold 4 slots of 16 bytes (the minimum legal geometry) and bounded sequences run at most 4 operations; per-harness unwind bounds are declared via #[kani::unwind] (16) on every harness. Bounds are recorded in verification/proof-registry.json; properties beyond the bound are covered by checked arithmetic plus the adversarial test matrix, and that gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: recorded central run 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): MEM-b07, MEM-b08, MEM-b09 VERIFIED; per-harness logs and central-run-results.tsv in verification/evidence/kani/; registry entries in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model adversarial inputs with kani::any over the full u64 handle space where the threat model (security/threat_model.md TM-2, TM-3) declares untrusted inputs.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-heap
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: 4-slot, 16-byte proof slabs and at most 4 operations per interleaving; the 2^32 generation-wrap residual is outside the model by construction (no harness performs 2^32 frees); unbounded universality is not claimed and is the declared FV-1 gap, mitigated by runtime checked arithmetic and the adversarial unit matrix.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the kernel heap slab core.
//!
//! Every harness runs against the same source the kernel ships; there is
//! no separate abstract model to drift out of sync. Bounds are declared
//! per harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::config::SlabConfig;
use crate::error::HeapError;
use crate::slab::{Slab, SlotHandle, SlotMeta};

/// Object size of the proof slabs: the minimum legal geometry.
pub(crate) const PROOF_OBJECT_SIZE: usize = 16;
/// Slot capacity of the proof slabs.
pub(crate) const PROOF_SLOTS: usize = 4;
/// Backing length of the proof slabs.
pub(crate) const PROOF_BACKING_LEN: usize = PROOF_OBJECT_SIZE * PROOF_SLOTS;
/// Operation count of the bounded interleaving harnesses.
pub(crate) const PROOF_STEPS: usize = 4;

/// Stores a handle in the first empty tracker cell.
// CEP:WHAT: Records one live handle in the fixed-size tracker array.
// CEP:WHY: The interleaving harnesses must track live handles without allocation; a fixed array plus first-free insert is the bounded substitute for the kernel's ownership side data.
// CEP:STATUS: complete
// CEP:FAILURE: none; a full tracker drops the handle silently, which the drain assertions would expose.
// CEP:ASSUMES: The tracker has a free cell whenever a handle is stored; guaranteed by the capacity-bounded interleavings.
// CEP:COST: O(tracker length); at most 4 iterations.
// CEP:EVIDENCE: Kani harnesses MEM-b07 and MEM-b10.
pub(crate) fn store_handle(live: &mut [Option<SlotHandle>], handle: SlotHandle) {
    let mut index = 0;
    while index < live.len() {
        if live[index].is_none() {
            live[index] = Some(handle);
            return;
        }
        index += 1;
    }
}

/// Counts tracked live handles.
// CEP:WHAT: Counts the Some entries of the live-handle tracker.
// CEP:WHY: The accounting invariant needs the tracker's count as an independent source of truth to compare against the slab counter.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function.
// CEP:ASSUMES: none.
// CEP:COST: O(tracker length); at most 4 iterations.
// CEP:EVIDENCE: Kani harness MEM-b07.
fn live_handle_count(live: &[Option<SlotHandle>]) -> u64 {
    let mut count = 0;
    let mut index = 0;
    while index < live.len() {
        if live[index].is_some() {
            count += 1;
        }
        index += 1;
    }
    count
}

/// Asserts no two tracked live handles name the same slot.
// CEP:WHAT: Checks slot-index distinctness over the live-handle tracker with a seen-bitmask.
// CEP:WHY: The no-shared-live-slot property is the allocation-uniqueness obligation (design.md 4.5); the bitmask makes duplicate detection one loop.
// CEP:STATUS: complete
// CEP:FAILURE: A violated assertion aborts the harness with a counterexample.
// CEP:ASSUMES: Slot indices stay below 32 (capacity 4 in the model).
// CEP:COST: O(tracker length); at most 4 iterations.
// CEP:EVIDENCE: Kani harness MEM-b07.
fn assert_live_handles_distinct(live: &[Option<SlotHandle>]) {
    let mut seen = 0u32;
    let mut index = 0;
    while index < live.len() {
        if let Some(handle) = live[index] {
            let bit = 1u32 << handle.slot_index();
            assert_eq!(seen & bit, 0, "two live handles share one slot");
            seen |= bit;
        }
        index += 1;
    }
}

/// Copies the slab control state into a comparable value.
// CEP:WHAT: Snapshots the live counter, free head, and metadata as an owned value.
// CEP:WHY: Transactionality assertions compare state before and after an operation; the snapshot must not borrow the slab because the comparison interleaves with mutable calls.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function.
// CEP:ASSUMES: The metadata slice is exactly PROOF_SLOTS long (harness construction).
// CEP:COST: O(capacity); at most 4 copies.
// CEP:EVIDENCE: Kani harness MEM-b09.
fn control_snapshot(slab: &Slab) -> (u64, Option<u32>, [SlotMeta; PROOF_SLOTS]) {
    let mut meta_copy = [SlotMeta::empty(); PROOF_SLOTS];
    let mut index = 0;
    while index < PROOF_SLOTS {
        meta_copy[index] = slab.meta[index];
        index += 1;
    }
    (slab.live, slab.free_head, meta_copy)
}

/// Harness: bounded sequences of alloc and free; every tracked live handle
/// names a distinct live slot, every tracked free succeeds, the counter
/// agrees with the tracker after every step, and free(alloc()) succeeds.
///
/// Model bound: 4 slots, at most 4 nondeterministic operations.
// CEP:ID: MEM-b07
// CEP:WHAT: Bounded alloc/free sequences preserve live-handle distinctness, tracker agreement, and the free(alloc()) inverse.
// CEP:WHY: Discharges allocation uniqueness and the alloc/free inverse obligation of design.md 4.5 for the bounded model.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded central run 2026-12-01: VERIFIED, 0 of 589 failed (3 unreachable); log verification/evidence/kani/proof_alloc_free_inverse_and_uniqueness.log; registry MEM-b07.
#[kani::proof]
#[kani::unwind(16)]
fn proof_alloc_free_inverse_and_uniqueness() {
    let mut backing = [0u8; PROOF_BACKING_LEN];
    let mut meta = [SlotMeta::empty(); PROOF_SLOTS];
    let config = SlabConfig::new(PROOF_OBJECT_SIZE, PROOF_SLOTS, false, false).unwrap();
    let mut slab = Slab::new(&config, &mut backing, &mut meta).unwrap();
    let mut live: [Option<SlotHandle>; PROOF_SLOTS] = [None; PROOF_SLOTS];
    let mut steps = 0;
    while steps < PROOF_STEPS {
        let operation: u8 = kani::any();
        if operation & 1 == 0 {
            if let Ok(handle) = slab.alloc() {
                store_handle(&mut live, handle);
            }
        } else {
            let pick: usize = kani::any();
            if pick < PROOF_SLOTS {
                if let Some(handle) = live[pick] {
                    assert!(slab.free(handle).is_ok(), "tracked live handle must free");
                    live[pick] = None;
                }
            }
        }
        assert_live_handles_distinct(&live);
        assert_eq!(slab.live_count(), live_handle_count(&live));
        assert_eq!(slab.live_count() + slab.free_count(), slab.capacity());
        steps += 1;
    }
    let mut index = 0;
    while index < PROOF_SLOTS {
        if let Some(handle) = live[index] {
            assert!(
                slab.free(handle).is_ok(),
                "drain must free every live handle"
            );
        }
        index += 1;
    }
    assert_eq!(slab.live_count(), 0);
    let fresh = match slab.alloc() {
        Ok(handle) => handle,
        Err(err) => panic!("drained slab must allocate: {err:?}"),
    };
    assert!(slab.free(fresh).is_ok(), "free(alloc()) must succeed");
    assert_eq!(slab.live_count(), 0);
    assert_eq!(slab.live_count() + slab.free_count(), slab.capacity());
}

/// Harness: allocation succeeds exactly at the capacity boundary, fails
/// Exhausted exactly one allocation later, and freeing any live handle
/// re-enables exactly one allocation that reuses the exact freed slot
/// with the advanced generation.
///
/// Model bound: 4 slots.
// CEP:ID: MEM-b08
// CEP:WHAT: Exact exhaustion, exact single-slot re-enable, exact slot reuse, and generation advance on reuse.
// CEP:WHY: Discharges the exact-accounting and reuse-identity obligations (design.md 4.3 memory statistics; CIV-REQ-006 minimal overhead means no over-allocation slack).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded central run 2026-12-01: VERIFIED, 0 of 580 failed (3 unreachable); log verification/evidence/kani/proof_exact_exhaustion_and_reuse.log; registry MEM-b08.
#[kani::proof]
#[kani::unwind(16)]
fn proof_exact_exhaustion_and_reuse() {
    let mut backing = [0u8; PROOF_BACKING_LEN];
    let mut meta = [SlotMeta::empty(); PROOF_SLOTS];
    let config = SlabConfig::new(PROOF_OBJECT_SIZE, PROOF_SLOTS, false, false).unwrap();
    let mut slab = Slab::new(&config, &mut backing, &mut meta).unwrap();
    let mut handles: [Option<SlotHandle>; PROOF_SLOTS] = [None; PROOF_SLOTS];
    let mut seen = 0u32;
    let mut index = 0;
    while index < PROOF_SLOTS {
        let handle = match slab.alloc() {
            Ok(handle) => handle,
            Err(err) => panic!("alloc must succeed before exhaustion: {err:?}"),
        };
        let bit = 1u32 << handle.slot_index();
        assert_eq!(seen & bit, 0, "slot allocated twice while live");
        seen |= bit;
        handles[index] = Some(handle);
        assert_eq!(slab.live_count(), index as u64 + 1);
        index += 1;
    }
    assert!(matches!(slab.alloc(), Err(HeapError::Exhausted)));
    assert_eq!(slab.free_count(), 0);
    let pick: usize = kani::any();
    kani::assume(pick < PROOF_SLOTS);
    let target = match handles[pick] {
        Some(handle) => handle,
        None => panic!("tracker cell must hold a handle"),
    };
    slab.free(target).unwrap();
    assert_eq!(slab.live_count(), PROOF_SLOTS as u64 - 1);
    let reused = match slab.alloc() {
        Ok(handle) => handle,
        Err(err) => panic!("one free must re-enable one alloc: {err:?}"),
    };
    assert_eq!(
        reused.slot_index(),
        target.slot_index(),
        "free-then-alloc must reuse the exact freed slot"
    );
    assert_eq!(
        reused.generation(),
        target.generation() + 1,
        "reuse must carry the advanced generation"
    );
    assert!(matches!(slab.alloc(), Err(HeapError::Exhausted)));
    assert_eq!(slab.live_count(), slab.live_popcount());
}

/// Harness: any u64 handle presented to free and slot_mut either matches
/// the one live slot (Ok) or fails closed with a typed error and no state
/// mutation; the double free of the accepted handle is refused
/// transactionally.
///
/// Model bound: 4 slots with one live allocation; handle input spans the
/// full u64 range (threat model TM-2, TM-3 untrusted argument).
// CEP:ID: MEM-b09
// CEP:WHAT: Fail-closed handle validation over the full u64 space for both the free path and the access path, with transactional double-free refusal.
// CEP:WHY: Discharges the no-double-free and no-use-after-free obligations over the full untrusted handle space (design.md 4.5; threat model TM-3).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded central run 2026-12-01: VERIFIED, 0 of 651 failed (3 unreachable); log verification/evidence/kani/proof_handle_fail_closed.log; registry MEM-b09.
#[kani::proof]
#[kani::unwind(16)]
fn proof_handle_fail_closed() {
    let mut backing = [0u8; PROOF_BACKING_LEN];
    let mut meta = [SlotMeta::empty(); PROOF_SLOTS];
    let config = SlabConfig::new(PROOF_OBJECT_SIZE, PROOF_SLOTS, false, false).unwrap();
    let mut slab = Slab::new(&config, &mut backing, &mut meta).unwrap();
    let live_handle = slab.alloc().unwrap();
    let before = control_snapshot(&slab);
    let raw: u64 = kani::any();
    let handle = SlotHandle::from_raw(raw);
    match slab.slot_mut(handle) {
        Ok(slot) => {
            assert_eq!(raw, live_handle.as_raw(), "only the live handle may access");
            assert_eq!(slot.len(), PROOF_OBJECT_SIZE);
        }
        Err(err) => assert!(
            matches!(
                err,
                HeapError::InvalidSlot | HeapError::SlotNotLive | HeapError::StaleHandle
            ),
            "access must fail closed with a typed error: {err:?}"
        ),
    }
    match slab.free(handle) {
        Ok(()) => {
            assert_eq!(raw, live_handle.as_raw(), "only the live handle may free");
            assert_eq!(slab.live_count(), before.0 - 1);
            match slab.free(handle) {
                Ok(()) => panic!("double free accepted"),
                Err(err) => assert!(
                    matches!(err, HeapError::SlotNotLive),
                    "double free must classify SlotNotLive: {err:?}"
                ),
            }
            let after = control_snapshot(&slab);
            assert_eq!(after.0, before.0 - 1);
            assert_eq!(after.1, Some(live_handle.slot_index()));
            let freed_slot = live_handle.slot_index() as usize;
            assert_eq!(
                after.2[freed_slot].generation(),
                before.2[freed_slot].generation() + 1
            );
        }
        Err(err) => {
            assert!(
                matches!(
                    err,
                    HeapError::InvalidSlot | HeapError::SlotNotLive | HeapError::StaleHandle
                ),
                "free must fail closed with a typed error: {err:?}"
            );
            let after = control_snapshot(&slab);
            assert_eq!(after, before, "rejected free must not mutate state");
        }
    }
}
