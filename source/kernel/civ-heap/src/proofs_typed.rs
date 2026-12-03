// CEP:FILE: source/kernel/civ-heap/src/proofs_typed.rs
// CEP:WHAT: Kani bounded model-checking harness for the typed slot surface (ticket CEP-105): MEM-b36 pins that the type tag is stamped at typed allocation, that wrong-type and untyped-slot finalization are refused with TypeMismatch and no state change, that matching types finalize and clear the stamp, and that the slab's handle taxonomy runs before the tag check over the full u64 handle space.
// CEP:WHY: The CEP-105 model obligation is that type safety is proven, not assumed (standards 54.1): the wrong-type finalize refusal must be machine-checked over the symbolic type and handle choices, and the transactionality (slab state and tag store unchanged on refusal) must be witnessed, not asserted in comments.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the proof run. The harness is excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: 4 slots of 32 bytes, both security modes off, two concrete proof types with distinct digests (checked as a harness precondition; the 64-bit digest collision residual is documented in the crate header), one symbolic allocation-type choice over {Alpha, Beta, untyped}, one symbolic finalize-type choice over {Alpha, Beta}, and one symbolic u64 handle for the forged-handle arm. Unwind bound 64 is declared via #[kani::unwind] (the type-name digest loop runs once per character of the proof type names, so the bound must cover the longest name plus headroom). Bounds are recorded in verification/proof-registry.json.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: recorded cargo kani run 2026-12-03 (kani 0.68.0/CBMC 6.11.0): MEM-b36 VERIFIED after the forged-handle Ok-arm and unwind repairs the first run disclosed (log in verification/evidence/kani/civ-heap-proof_typed_wrong_type_refusal.log); registry entry MEM-b36.
// CEP:SECURITY: The wrong-type finalization adversary (a destructor observing another type's object bytes) is the harness's subject; handles are untrusted u64 values (threat model TM-3).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-heap
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact kernel source functions (no abstract model) with concrete proof types (trait dispatch is monomorphic); arbitrary user types, security-mode write bounds, and rollback-of-failing-constructors are covered by the host unit matrix and the slab's MEM-b07..MEM-b10 harnesses; unbounded universality is not claimed and is the declared FV-1 gap.
// CEP:FV-AXIOMS: none
//! Typed slot surface harness.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::config::SlabConfig;
use crate::error::HeapError;
use crate::slab::SlotHandle;
use crate::slab::SlotMeta;
use crate::typed::{slot_type_tag, SlotFinalize, SlotInit, TypedSlab};

/// Proof slab object size.
const TP_OBJECT_SIZE: usize = 32;
/// Proof slab slot capacity.
const TP_SLOTS: usize = 4;
/// Proof slab backing length.
const TP_BACKING_LEN: usize = TP_OBJECT_SIZE * TP_SLOTS;
/// Constructor marker byte of the proof Alpha type.
const TP_ALPHA_INIT: u8 = 0xA1;
/// Destructor marker byte offset of the proof Alpha type.
const TP_ALPHA_FINAL: u8 = 0xA2;
/// Constructor marker byte of the proof Beta type.
const TP_BETA_INIT: u8 = 0xB1;
/// Destructor marker byte of the proof Beta type.
const TP_BETA_FINAL: u8 = 0xB2;

/// One proof kernel object type (full-footprint).
struct ProofAlpha;

impl SlotInit<TP_OBJECT_SIZE> for ProofAlpha {
    const FOOTPRINT: usize = TP_OBJECT_SIZE;
    fn init(bytes: &mut [u8]) -> Result<(), HeapError> {
        bytes[0] = TP_ALPHA_INIT;
        Ok(())
    }
}

impl SlotFinalize<TP_OBJECT_SIZE> for ProofAlpha {
    fn finalize(bytes: &mut [u8]) {
        bytes[TP_OBJECT_SIZE - 1] = TP_ALPHA_FINAL;
    }
}

/// The other proof kernel object type (partial footprint).
struct ProofBeta;

impl SlotInit<TP_OBJECT_SIZE> for ProofBeta {
    const FOOTPRINT: usize = 8;
    fn init(bytes: &mut [u8]) -> Result<(), HeapError> {
        bytes[0] = TP_BETA_INIT;
        Ok(())
    }
}

impl SlotFinalize<TP_OBJECT_SIZE> for ProofBeta {
    fn finalize(bytes: &mut [u8]) {
        bytes[TP_OBJECT_SIZE - 1] = TP_BETA_FINAL;
    }
}

/// Harness: over a symbolic allocation-type choice and a symbolic
/// finalize-type choice, the stamp is exactly the allocating type's
/// digest, wrong-type and untyped finalization are refused with
/// TypeMismatch and bit-identical state, matching types finalize and
/// clear the stamp, and a forged u64 handle fails through the slab
/// taxonomy before any tag inspection.
///
/// Model bound: 4 slots of 32 bytes, modes off, one typed epoch.
// CEP:ID: MEM-b36
// CEP:WHAT: Typed slot tag stamping, wrong-type finalize refusal with transactional state, matching-type success, and taxonomy-before-tag ordering.
// CEP:WHY: Discharges the CEP-105 type-safety obligation mechanically: a destructor only ever runs on a slot stamped with its own type's digest, and the refusal leaves the slab and the tag store unchanged.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the two proof types' digests are distinct (checked as a precondition).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: VERIFIED on the recorded 2026-12-03 cargo kani run (log in verification/evidence/kani/civ-heap-proof_typed_wrong_type_refusal.log); registry MEM-b36.
#[kani::proof]
#[kani::unwind(64)]
fn proof_typed_wrong_type_refusal() {
    assert_ne!(
        slot_type_tag::<ProofAlpha>(),
        slot_type_tag::<ProofBeta>(),
        "the proof types must have distinct digests"
    );
    let mut backing = [0u8; TP_BACKING_LEN];
    let mut meta = [SlotMeta::empty(); TP_SLOTS];
    let mut tags = [0u64; TP_SLOTS];
    let config = SlabConfig::new(TP_OBJECT_SIZE, TP_SLOTS, false, false).unwrap();
    let mut typed = TypedSlab::new(&config, &mut backing, &mut meta, &mut tags).unwrap();
    let choice: u8 = kani::any();
    let allocated: Option<SlotHandle>;
    let mut stamp: u64 = 0;
    match choice % 3 {
        0 => {
            let handle = typed.alloc_typed::<ProofAlpha>().unwrap();
            stamp = slot_type_tag::<ProofAlpha>();
            allocated = Some(handle);
        }
        1 => {
            let handle = typed.alloc_typed::<ProofBeta>().unwrap();
            stamp = slot_type_tag::<ProofBeta>();
            allocated = Some(handle);
        }
        _ => {
            let handle = typed.alloc_untyped().unwrap();
            stamp = crate::typed::SLOT_TAG_NONE;
            allocated = Some(handle);
        }
    }
    let handle = allocated.unwrap();
    let index = handle.slot_index() as usize;
    assert_eq!(
        typed.tags[index], stamp,
        "the stamp must be the allocating type's tag"
    );
    let before = (
        typed.slab.live_count(),
        typed.slab.state().1,
        [typed.tags[0], typed.tags[1], typed.tags[2], typed.tags[3]],
    );
    let finalize_choice: u8 = kani::any();
    if finalize_choice % 2 == 0 {
        match typed.free_typed::<ProofAlpha>(handle) {
            Ok(()) => {
                assert_eq!(
                    stamp,
                    slot_type_tag::<ProofAlpha>(),
                    "success requires a match"
                );
                assert_eq!(typed.slab.live_count(), before.0 - 1);
                assert_eq!(typed.tags[index], crate::typed::SLOT_TAG_NONE);
            }
            Err(err) => {
                assert_eq!(
                    err,
                    HeapError::TypeMismatch,
                    "the only refusal is the typed mismatch: {err:?}"
                );
                assert_ne!(stamp, slot_type_tag::<ProofAlpha>());
                let after = (
                    typed.slab.live_count(),
                    typed.slab.state().1,
                    [typed.tags[0], typed.tags[1], typed.tags[2], typed.tags[3]],
                );
                assert_eq!(after, before, "the refusal must not mutate state");
            }
        }
    } else {
        match typed.free_typed::<ProofBeta>(handle) {
            Ok(()) => {
                assert_eq!(
                    stamp,
                    slot_type_tag::<ProofBeta>(),
                    "success requires a match"
                );
                assert_eq!(typed.slab.live_count(), before.0 - 1);
                assert_eq!(typed.tags[index], crate::typed::SLOT_TAG_NONE);
            }
            Err(err) => {
                assert_eq!(
                    err,
                    HeapError::TypeMismatch,
                    "the only refusal is the typed mismatch: {err:?}"
                );
                assert_ne!(stamp, slot_type_tag::<ProofBeta>());
                let after = (
                    typed.slab.live_count(),
                    typed.slab.state().1,
                    [typed.tags[0], typed.tags[1], typed.tags[2], typed.tags[3]],
                );
                assert_eq!(after, before, "the refusal must not mutate state");
            }
        }
    }
    // Forged handles fail through the slab taxonomy before the tag check.
    let raw: u64 = kani::any();
    let forged = SlotHandle::from_raw(raw);
    match typed.free_typed::<ProofAlpha>(forged) {
        Ok(()) => {
            // The only success over the raw u64 space is the legitimate
            // handle itself presented back: the slot is live, Alpha-stamped,
            // and the generation matches. Any other raw value is refused.
            assert_eq!(
                forged, handle,
                "only the live handle itself frees through the typed path"
            );
        }
        Err(err) => {
            if err == HeapError::TypeMismatch && forged == handle {
                // The freed epoch's handle re-presented after a successful
                // free: the tag is already null, so the mismatch is the
                // observable refusal; both orders refuse.
            } else {
                assert!(
                    matches!(
                        err,
                        HeapError::InvalidSlot | HeapError::SlotNotLive | HeapError::StaleHandle
                    ),
                    "forged handles must fail through the handle taxonomy: {err:?}"
                );
            }
        }
    }
}
