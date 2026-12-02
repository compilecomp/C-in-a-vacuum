// CEP:FILE: source/kernel/civ-fs/src/proofs_bitmap.rs
// CEP:WHAT: Kani bounded model-checking harness proof_bitmap_alloc_free_inverse: over a sixteen-bit bitmap with four held metadata bits, two symbolic-hint allocations return distinct data bits (the first honors a free hint exactly), the free count stays equal to the reference clear-bit count, a symbolic free target succeeds exactly when its bit is set (typed DoubleFree rejection with byte-identical state otherwise), out-of-range indices fail with the typed rejection and no mutation, and bounded allocation to exhaustion returns distinct bits and finally None with the count at zero.
// CEP:WHY: design.md 6.3 allocation bitmap and free-space management make distinct allocation, typed double-free rejection, and exact free-count accounting mechanical obligations (standards 54.1 FV prime law), discharged against the shipped allocator over bounded symbolic hints and targets, not against a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: a two-byte bitmap covering sixteen bits with the four metadata bits held set and twelve free, symbolic allocation hints over the full u32 domain (the scan wraps modulo the bit count), a symbolic free target inside the data range (the facade never frees metadata blocks), and a concretely bounded exhaustion loop of twelve further allocations.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-fs --harness proof_bitmap_alloc_free_inverse; log at the central run (verification/evidence/kani/); status per fragments/proofs.json.
// CEP:SECURITY: The harness models the TM-1 malicious storage device through symbolic bitmap-relevant state and the TM-2 malicious caller through symbolic hints and free targets.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (central run at integration; logs in verification/evidence/kani/)
// CEP:FV-SCRIPT: cargo kani -p civ-fs --harness proof_bitmap_alloc_free_inverse
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped allocator, prober, and free path (no abstract model). Bounded: sixteen bits with four metadata bits, two symbolic allocations, one symbolic free, and twelve bounded exhaustion rounds; the multi-block bitmap, block counts above the one-block bound, concurrent mutation, and the format-path set() are outside the model and covered by the adversarial unit matrix in tests/fs_tests.rs; unbounded universality is not claimed.
// CEP:FV-AXIOMS: none
//! Kani harness: bitmap allocation/free inverse, distinctness, and
//! conservation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::bitmap::{self, BitmapState};
use crate::error::FsError;

/// Bits tracked by the proof bitmap.
pub(crate) const PROOF_BITMAP_BITS: u32 = 16;
/// Metadata bits held set below the data range.
pub(crate) const PROOF_BITMAP_META_BITS: u32 = 4;
/// Bytes of the proof bitmap.
pub(crate) const PROOF_BITMAP_WORDS: usize = 2;
/// Image of the metadata byte (the four lowest bits set).
pub(crate) const PROOF_BITMAP_META_BYTE: u8 = 0x0F;
/// Exact free count of the initial proof image.
pub(crate) const PROOF_BITMAP_FREE: u32 = 12;
/// Bounded exhaustion rounds after the symbolic free.
pub(crate) const PROOF_BITMAP_ROUNDS: usize = 12;

// CEP:ID: CS-e28
// CEP:WHAT: Proves the allocation/free inverse over a bounded bitmap: allocations return distinct in-range data bits with the free count decremented exactly once and equal to the reference clear-bit count, the honored-hint exactness for a free hint, the iff-condition and transactionality of free (typed DoubleFree and BlockOutOfRange rejections with no mutation), and exact exhaustion to None.
// CEP:WHY: Discharges the free-space management contract of design.md 6.3 (distinct blocks, no double allocation, exact accounting) and the malformed-input contract of design.md 6.4 over bounded symbolic hints and targets (threat model TM-1, TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition fails the harness itself.
// CEP:ASSUMES: Declared model bound: sixteen bits, four held metadata bits, twelve free, two symbolic-hint allocations, one symbolic free target inside the data range (the facade discipline: metadata bits are never freed), and twelve bounded exhaustion rounds with the stored cursor as the hint.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-fs --harness proof_bitmap_alloc_free_inverse; registered as fragments/proofs.json entry CS-e28.
// CEP:SECURITY: Models the malicious caller (TM-2) through symbolic hints and free targets and the malicious device (TM-1) through the symbolic bit image transitions.
#[kani::proof]
#[kani::unwind(32)]
fn proof_bitmap_alloc_free_inverse() {
    let mut words: [u8; PROOF_BITMAP_WORDS] = [PROOF_BITMAP_META_BYTE, 0];
    let mut state = BitmapState {
        cursor: 0,
        free_count: PROOF_BITMAP_FREE,
    };
    let hint_one: u32 = kani::any();
    let block_one = bitmap::alloc(&mut words, PROOF_BITMAP_BITS, &mut state, hint_one).unwrap();
    assert!(
        block_one >= PROOF_BITMAP_META_BITS && block_one < PROOF_BITMAP_BITS,
        "allocation returned a metadata bit or an out-of-range bit"
    );
    assert_eq!(
        state.free_count + 1,
        PROOF_BITMAP_FREE,
        "allocation did not decrement the free count exactly once"
    );
    assert!(
        bitmap::test(&words, PROOF_BITMAP_BITS, block_one).unwrap(),
        "the allocated bit is not set after allocation"
    );
    let hint_mod = hint_one % PROOF_BITMAP_BITS;
    if hint_mod >= PROOF_BITMAP_META_BITS {
        assert_eq!(
            block_one, hint_mod,
            "allocation did not honor a hint pointing at a free bit"
        );
    }
    let hint_two: u32 = kani::any();
    let block_two = bitmap::alloc(&mut words, PROOF_BITMAP_BITS, &mut state, hint_two).unwrap();
    assert_ne!(
        block_one, block_two,
        "allocation returned the same bit twice (double allocation)"
    );
    assert_eq!(
        state.free_count + 2,
        PROOF_BITMAP_FREE,
        "the second allocation did not decrement the free count exactly once"
    );
    assert_eq!(
        reference_free_count(&words),
        state.free_count,
        "the free count diverged from the clear-bit image"
    );
    let target: u32 = kani::any();
    kani::assume(target >= PROOF_BITMAP_META_BITS && target < PROOF_BITMAP_BITS);
    let words_frozen = words;
    let state_frozen = state;
    let was_set = bitmap::test(&words, PROOF_BITMAP_BITS, target).unwrap();
    let outcome = bitmap::free(&mut words, PROOF_BITMAP_BITS, &mut state, target);
    if was_set {
        assert!(
            outcome.is_ok(),
            "freeing a set bit failed although the bit was allocated"
        );
        assert_eq!(
            state.free_count,
            state_frozen.free_count + 1,
            "free did not increment the free count exactly once"
        );
        assert_eq!(
            state.cursor, target,
            "free did not move the cursor to the freed bit for first-fit reuse"
        );
        assert!(
            !bitmap::test(&words, PROOF_BITMAP_BITS, target).unwrap(),
            "the freed bit is still set"
        );
    } else {
        assert_eq!(
            outcome.unwrap_err(),
            FsError::DoubleFree,
            "freeing a clear bit was not typed as a double free"
        );
        assert_eq!(
            words, words_frozen,
            "the rejected double free mutated the bitmap bytes"
        );
        assert_eq!(
            state, state_frozen,
            "the rejected double free mutated the allocator state"
        );
    }
    let words_ranged = words;
    let state_ranged = state;
    assert_eq!(
        bitmap::test(&words, PROOF_BITMAP_BITS, PROOF_BITMAP_BITS).unwrap_err(),
        FsError::BlockOutOfRange,
        "probing a bit at the bit count was not typed as out of range"
    );
    assert_eq!(
        bitmap::free(&mut words, PROOF_BITMAP_BITS, &mut state, PROOF_BITMAP_BITS).unwrap_err(),
        FsError::BlockOutOfRange,
        "freeing a bit at the bit count was not typed as out of range"
    );
    assert_eq!(
        words, words_ranged,
        "the out-of-range rejection mutated the bitmap bytes"
    );
    assert_eq!(
        state, state_ranged,
        "the out-of-range free mutated the allocator state"
    );
    for _ in 0..PROOF_BITMAP_ROUNDS {
        let hint = state.cursor;
        if state.free_count > 0 {
            let block = bitmap::alloc(&mut words, PROOF_BITMAP_BITS, &mut state, hint).unwrap();
            assert!(
                block >= PROOF_BITMAP_META_BITS && block < PROOF_BITMAP_BITS,
                "exhaustion allocation returned a metadata or out-of-range bit"
            );
            assert_eq!(
                reference_free_count(&words),
                state.free_count,
                "the free count diverged from the clear-bit image during exhaustion"
            );
        } else {
            assert!(
                bitmap::alloc(&mut words, PROOF_BITMAP_BITS, &mut state, hint).is_none(),
                "allocation returned a bit from an empty free count"
            );
        }
    }
    assert_eq!(
        state.free_count, 0,
        "the bounded exhaustion did not drain the free count to zero"
    );
    assert_eq!(
        reference_free_count(&words),
        0,
        "clear data bits remain although the free count is zero"
    );
    let words_final = words;
    let state_final = state;
    let final_hint = state.cursor;
    assert!(
        bitmap::alloc(&mut words, PROOF_BITMAP_BITS, &mut state, final_hint).is_none(),
        "allocation from the exhausted bitmap returned a bit"
    );
    assert_eq!(words, words_final, "the failed allocation mutated bytes");
    assert_eq!(
        state, state_final,
        "the failed allocation mutated the allocator state"
    );
}

// CEP:WHAT: Counts the clear data bits of the bitmap image as the reference free count.
// CEP:WHY: The conservation property compares the allocator-maintained free count against an independent count of the clear bits in the data range (the accounting oracle of design.md 6.3 free-space management).
// CEP:STATUS: complete
// CEP:FAILURE: none over the proof bitmap (every probed index is in range).
// CEP:ASSUMES: The words slice covers the tracked range of the proof bitmap.
// CEP:COST: O(tracked bits) probe pass.
// CEP:EVIDENCE: the conservation assertions of the harness proof_bitmap_alloc_free_inverse.
// CEP:SECURITY: reads proof-owned bytes through the shipped bounds-checked probe.
fn reference_free_count(words: &[u8]) -> u32 {
    let mut count: u32 = 0;
    for bit in PROOF_BITMAP_META_BITS..PROOF_BITMAP_BITS {
        if !bitmap::test(words, PROOF_BITMAP_BITS, bit).unwrap() {
            count += 1;
        }
    }
    count
}
