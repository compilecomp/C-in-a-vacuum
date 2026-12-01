// CEP:FILE: source/kernel/civ-heap/src/proofs_integrity.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the kernel heap's structural integrity: the accounting, counter-agreement, and free-list-integrity invariant with zero-on-alloc and poison write bounds under both security modes, and fail-closed construction over symbolic configurations and slice lengths.
// CEP:WHY: design.md 4.3 memory statistics and design.md 1.3 security modes, plus the TM-1/TM-2 fail-closed construction obligation, must be discharged mechanically; the shared model constants and tracker come from proofs.rs so the model is defined once.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the proof run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model inherited from proofs.rs (4 slots, 16-byte objects, at most 4 operations per interleaving); the construction harness bounds are object size <= 520, capacity <= 2, backing use length <= 1040, and metadata use length <= 2 with both security modes off (the mode paths are covered by the write-bounds harness). Per-harness unwind bounds are declared via #[kani::unwind] (16 to 28). Bounds are recorded in verification/proof-registry.json.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: recorded central run 2026-12-01 (kani 0.68.0/CBMC 6.11.0, 2 vCPU/4 GiB): MEM-b10 VERIFIED, MEM-b11 RUN RESOURCE-LIMITED (solver abort, non-claim); per-harness logs and central-run-results.tsv in verification/evidence/kani/; registry entries in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model adversarial inputs with kani::any over symbolic configurations and lengths where the threat model (security/threat_model.md TM-1, TM-2) declares untrusted inputs.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-heap
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded per the assumptions; the unreachable Overflow arm of construction on 64-bit hosts is covered by the checked-arithmetic code path and the declared FV-1 gap note; unbounded universality is not claimed.
// CEP:FV-AXIOMS: none
//! Structural-integrity harnesses for the kernel heap.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::bytes::SlotBytes;
use crate::config::SlabConfig;
use crate::proofs::{store_handle, PROOF_BACKING_LEN, PROOF_OBJECT_SIZE, PROOF_SLOTS, PROOF_STEPS};
use crate::slab::{Slab, SlotHandle, SlotMeta, FREE_LINK_OFFSET, POISON_BYTE};

/// Width of the free-list link in bytes.
const PROOF_LINK_WIDTH: usize = 8;
/// Symbolic object-size bound for the construction harness (covers the
/// 512 boundary and misaligned neighbors).
const PROOF_SIZE_BOUND: usize = 520;
/// Symbolic capacity bound for the construction harness.
const PROOF_CAP_BOUND: usize = 2;
/// Backing array length for the construction harness.
const PROOF_CONSTRUCTION_BACKING: usize = PROOF_SIZE_BOUND * PROOF_CAP_BOUND;
/// Metadata array length for the construction harness.
const PROOF_CONSTRUCTION_META: usize = PROOF_CAP_BOUND;
/// Sentinel byte proving that rejected constructions write nothing.
const PROOF_SENTINEL: u8 = 0x5A;

/// Walks the intrusive free list, asserting integrity, and returns the
/// listed-slot count and seen bitmask.
// CEP:ID: MEM-b10h
// CEP:WHAT: Follows the free-list links through the free slots' own bytes, asserting every link is in domain, no slot repeats, and no listed slot is live.
// CEP:WHY: Free-list integrity keeps alloc's link read trusted-by-construction; the walker is the mechanical witness that the list covers exactly the free slots (the civ-capability free-list-covers-free-slots pattern applied to the byte-resident link).
// CEP:STATUS: complete
// CEP:FAILURE: A violated assertion aborts the harness with a counterexample; the walk cannot panic inside the declared capacity bound.
// CEP:ASSUMES: The walk is bounded by PROOF_SLOTS; links are read from slot bytes at FREE_LINK_OFFSET.
// CEP:COST: O(capacity); at most 4 link reads.
// CEP:EVIDENCE: Kani harness MEM-b10.
fn walk_free_list(slab: &mut Slab) -> (u64, u32) {
    let mut seen = 0u32;
    let mut count = 0u64;
    let mut cursor = slab.free_head;
    let mut steps = 0;
    while steps < PROOF_SLOTS {
        let index = match cursor {
            None => break,
            Some(index) => index,
        };
        let bit = 1u32 << index;
        assert_eq!(seen & bit, 0, "free list revisits a slot");
        assert!(
            !slab.meta[index as usize].allocated,
            "free list contains a live slot"
        );
        seen |= bit;
        count += 1;
        let start = index as usize * slab.object_size;
        let end = start + slab.object_size;
        let link = SlotBytes::new(&mut slab.backing[start..end])
            .read_u64_le(FREE_LINK_OFFSET)
            .unwrap();
        cursor = match link {
            u64::MAX => None,
            value => {
                assert!(
                    value < PROOF_SLOTS as u64,
                    "free-list link escaped capacity"
                );
                Some(value as u32)
            }
        };
        steps += 1;
    }
    (count, seen)
}

/// Harness: with both security modes enabled, the accounting invariant,
/// the counter/popcount agreement, free-list integrity, the zero-on-alloc
/// clearing, and the poison write bounds hold after every operation of a
/// bounded interleaving.
///
/// Model bound: 4 slots of 16 bytes, zero-on-alloc and poison-on-free
/// enabled, at most 4 nondeterministic operations.
// CEP:ID: MEM-b10
// CEP:WHAT: Accounting, agreement, and free-list integrity after every operation, with zero and poison writes staying inside the slot.
// CEP:WHY: Discharges crate invariants 2 and 3 and the write-bounds obligation for both security modes (design.md 1.3, 4.3; CIV-REQ-006).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded central run 2026-12-01: VERIFIED, 0 of 658 failed (1 unreachable); log verification/evidence/kani/proof_accounting_invariant_and_write_bounds.log; registry MEM-b10.
#[kani::proof]
#[kani::unwind(28)]
fn proof_accounting_invariant_and_write_bounds() {
    let mut backing = [0u8; PROOF_BACKING_LEN];
    let mut meta = [SlotMeta::empty(); PROOF_SLOTS];
    let config = SlabConfig::new(PROOF_OBJECT_SIZE, PROOF_SLOTS, true, true).unwrap();
    let mut slab = Slab::new(&config, &mut backing, &mut meta).unwrap();
    let mut live: [Option<SlotHandle>; PROOF_SLOTS] = [None; PROOF_SLOTS];
    let mut steps = 0;
    while steps < PROOF_STEPS {
        let operation: u8 = kani::any();
        if operation & 1 == 0 {
            if let Ok(handle) = slab.alloc() {
                store_handle(&mut live, handle);
                let start = handle.slot_index() as usize * PROOF_OBJECT_SIZE;
                let mut offset = start;
                while offset < start + PROOF_OBJECT_SIZE {
                    assert_eq!(slab.backing[offset], 0, "zero-on-alloc must clear the slot");
                    offset += 1;
                }
            }
        } else {
            let pick: usize = kani::any();
            if pick < PROOF_SLOTS {
                if let Some(handle) = live[pick] {
                    let start = handle.slot_index() as usize * PROOF_OBJECT_SIZE;
                    slab.free(handle).unwrap();
                    live[pick] = None;
                    let mut offset = start + PROOF_LINK_WIDTH;
                    while offset < start + PROOF_OBJECT_SIZE {
                        assert_eq!(
                            slab.backing[offset], POISON_BYTE,
                            "poison-on-free must fill the slot body"
                        );
                        offset += 1;
                    }
                }
            }
        }
        assert_eq!(slab.live_count() + slab.free_count(), slab.capacity());
        assert_eq!(slab.live_count(), slab.live_popcount());
        let (listed, _seen) = walk_free_list(&mut slab);
        assert_eq!(
            listed,
            slab.free_count(),
            "free list must cover the free slots"
        );
        steps += 1;
    }
    assert_eq!(slab.live_count() + slab.free_count(), slab.capacity());
}

/// Harness: construction accepts exactly the structurally valid
/// configurations and rejects everything else without panicking or
/// writing.
///
/// Model bound: object size <= 520, capacity <= 2, backing use length
/// <= 1040, metadata use length <= 2.
// CEP:ID: MEM-b11
// CEP:WHAT: Construction fail-closed over symbolic configuration and slice lengths, with the no-write-on-rejection property pinned by a sentinel byte.
// CEP:WHY: Discharges TM-1/TM-2 fail-closed construction and the exact backing-length rule over symbolic values within the declared bound.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the 64-bit-unreachable Overflow arm is the declared refinement gap.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: recorded central run 2026-12-01: RUN RESOURCE-LIMITED (CBMC out of memory during propositional reduction, 2 vCPU/4 GiB), property NOT claimed; log verification/evidence/kani/proof_construction_fail_closed.log; registry MEM-b11.
#[kani::proof]
#[kani::unwind(16)]
fn proof_construction_fail_closed() {
    let object_size: usize = kani::any();
    kani::assume(object_size <= PROOF_SIZE_BOUND);
    let capacity: usize = kani::any();
    kani::assume(capacity <= PROOF_CAP_BOUND);
    let use_len: usize = kani::any();
    kani::assume(use_len <= PROOF_CONSTRUCTION_BACKING);
    let use_meta: usize = kani::any();
    kani::assume(use_meta <= PROOF_CONSTRUCTION_META);
    let mut backing = [0u8; PROOF_CONSTRUCTION_BACKING];
    let mut meta = [SlotMeta::empty(); PROOF_CONSTRUCTION_META];
    backing[0] = PROOF_SENTINEL;
    let result = SlabConfig::new(object_size, capacity, false, false)
        .and_then(|config| Slab::new(&config, &mut backing[..use_len], &mut meta[..use_meta]));
    let aligned = object_size.is_multiple_of(SlabConfig::ALIGNMENT);
    let size_ok =
        object_size >= SlabConfig::MIN_OBJECT_SIZE && object_size <= SlabConfig::MAX_OBJECT_SIZE;
    let cap_ok = capacity > 0 && capacity <= SlabConfig::SLOT_INDEX_LIMIT;
    let expected_ok =
        aligned && size_ok && cap_ok && use_len == object_size * capacity && use_meta == capacity;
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
                backing[0], PROOF_SENTINEL,
                "rejected construction must not write the backing store"
            );
        }
    }
}
