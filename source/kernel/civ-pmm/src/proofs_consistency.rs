// CEP:FILE: source/kernel/civ-pmm/src/proofs_consistency.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the bitmap and allocator consistency properties: run-search agreement with the independent run verifier, run-set bounds over symbolic lengths, cyclic-scan agreement with the two-segment composition, fused-run agreement with a naive first-fit reference, and the transactionality of every fallible allocator operation.
// CEP:WHY: design.md 4.5 memory-correctness obligations and CEP-SMT-01 transactionality must be discharged mechanically over symbolic inputs (standards 54.1 FV prime law); these harnesses are the consistency half of the civ-pmm proof surface, split from proofs.rs to honor the 62.5.1 line limits.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: one bitmap word (64 bits) or one allocator window (<= 64 frames), per-harness unwind bounds declared via #[kani::unwind] (annotated on every harness), and bitmap/allocator inputs are symbolic over their declared ranges. Bounds are recorded in verification/proof-registry.json; properties beyond the bound are covered by checked arithmetic plus tests, and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-pmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json); registry entries in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model adversarial inputs with kani::any over full u64 ranges where the threat model (security/threat_model.md TM-1, TM-2) declares untrusted inputs.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-pmm
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: single-word bitmaps and <= 64-frame allocator windows; unbounded universality is not claimed and is the declared FV-1 gap, mitigated by runtime checked arithmetic.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for bitmap and allocator consistency.
//!
//! Every harness runs against the same source the kernel ships. Bounds are
//! declared per harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::allocator::FrameAllocator;
use crate::bitmap::Bitmap;
use crate::error::PmmError;
use crate::frame::{Frame, FrameRange, PhysAddr, FRAME_SIZE_BYTES};

/// Proof base address: frame-aligned, far from zero, window arithmetic safe.
const PROOF_BASE: u64 = 0x1000_0000;
/// Frame number of PROOF_BASE.
const PROOF_BASE_FRAME: u64 = PROOF_BASE / FRAME_SIZE_BYTES;

/// Harness: find_zero_run agreement with the run_is_zero verifier and
/// minimality of the returned origin.
///
/// Property 1: a Some(p) result implies the run at p is verified free and
/// lies within [from, limit). Property 2: a Some(p) result is minimal; no
/// earlier origin hosts the run. Property 3: a None result implies no
/// origin in the interval hosts the run. Together these pin first-fit
/// completeness (the property alloc_contiguous relies on) for the bounded
/// single-word state space, exercising word-boundary masking adversarially.
///
/// Model bound: one bitmap word (64 bits); run length 1..=64; window within
/// the word. Multi-word windows are covered by the allocator unit tests (the
/// declared single-word Kani bound is the refinement gap for this harness).
// CEP:ID: MEM-a15h
// CEP:WHAT: Kani harness proving find_zero_run agreement with run_is_zero and minimality of the returned origin over the bounded single-word space.
// CEP:WHY: First-fit completeness is the property alloc_contiguous relies on; pinning it against the independent verifier on symbolic word values puts the adversarial masking patterns inside the model instead of sampling them.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: One bitmap word (64 bits); run length 1..=64; window within the word; multi-word windows are the declared FV-1 refinement gap covered by the allocator unit tests.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-pmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json).
#[kani::proof]
#[kani::unwind(72)]
fn proof_bitmap_run_search_consistent() {
    let word: u64 = kani::any();
    let mut backing = [word];
    let bitmap = Bitmap::new(&mut backing);

    let from: u64 = kani::any();
    let run_len: u64 = kani::any();
    let limit: u64 = kani::any();
    kani::assume(from <= limit && limit <= 64);
    kani::assume(run_len >= 1 && run_len <= 64);

    let result = bitmap.find_zero_run(from, run_len, limit);
    match result {
        Ok(Some(origin)) => {
            assert!(origin >= from, "origin precedes the search start");
            assert!(origin + run_len <= limit, "run escapes the window");
            assert!(
                matches!(bitmap.run_is_zero(origin, run_len), Ok(true)),
                "returned run is not free"
            );
            let mut earlier = from;
            while earlier < origin {
                assert!(
                    !matches!(bitmap.run_is_zero(earlier, run_len), Ok(true)),
                    "an earlier origin hosts the run: minimality violated"
                );
                earlier += 1;
            }
        }
        Ok(None) => {
            let mut candidate = from;
            while candidate + run_len <= limit {
                assert!(
                    !matches!(bitmap.run_is_zero(candidate, run_len), Ok(true)),
                    "find_zero_run reported None despite a free run"
                );
                candidate += 1;
            }
        }
        Err(_) => {
            assert!(
                run_len == 0 || from > limit,
                "Err requires a structural violation"
            );
        }
    }
}

/// Harness: set_run flips exactly the requested run, requires the run free,
/// and rejects structural violations.
///
/// Property 1: Ok(set_run) over a verified-free run raises the popcount by
/// exactly run_len and sets every bit of the run. Property 2: zero-length
/// and out-of-bounds runs are rejected with InvalidArgument and leave the
/// bitmap unchanged. Property 3: the debug precondition (run free) is
/// discharged by construction: the harness only calls set_run over runs it
/// verified free with run_is_zero.
///
/// Model bound: one bitmap word (64 bits).
// CEP:ID: MEM-a16h
// CEP:WHAT: Kani harness proving set_run flips exactly the requested run and rejects structural violations without mutation.
// CEP:WHY: set_run's exact-flip contract backs reserve_range and alloc_contiguous accounting; the Ok/Err biconditional over symbolic word values covers the position-0 and position-63 masking edges symbolically.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: One bitmap word (64 bits); run in 1..=64 within bounds; the free-run precondition is established by run_is_zero inside the harness before every set_run call.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-pmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json).
#[kani::proof]
#[kani::unwind(72)]
fn proof_bitmap_set_run_bounds() {
    let word: u64 = kani::any();
    let mut backing = [word];
    let mut bitmap = Bitmap::new(&mut backing);

    let start: u64 = kani::any();
    let run_len: u64 = kani::any();
    kani::assume(run_len >= 1 && run_len <= 64);
    // Overflow-safe bound: 64 - run_len >= 0, so the subtraction cannot
    // wrap and start + run_len <= 64 holds without evaluating an unchecked
    // addition on a symbolic operand.
    kani::assume(start <= 64 - run_len);

    let free_before = matches!(bitmap.run_is_zero(start, run_len), Ok(true));
    let popcount_before = bitmap.popcount();
    if free_before {
        // set_run's contract over verified-free runs: exact flip.
        bitmap.set_run(start, run_len).unwrap();
        assert_eq!(bitmap.popcount(), popcount_before + run_len);
        let mut bit = start;
        while bit < start + run_len {
            assert!(matches!(bitmap.get(bit), Ok(true)));
            bit += 1;
        }
    } else {
        // set_run's precondition is a verified-free run, enforced by a
        // debug assertion that traps on violation; the harness therefore
        // must not call it over a non-free run. Structural rejections are
        // covered by the concrete calls below.
        assert!(matches!(
            bitmap.set_run(0, 0),
            Err(PmmError::InvalidArgument)
        ));
        assert!(matches!(
            bitmap.set_run(64, 1),
            Err(PmmError::InvalidArgument)
        ));
        assert!(matches!(
            bitmap.set_run(u64::MAX, 1),
            Err(PmmError::Overflow)
        ));
        assert_eq!(bitmap.popcount(), popcount_before, "failed set_run mutated");
    }
}

/// Harness: transactionality of every fallible allocator operation
/// (CEP-SMT-01 PROFILE: TRANSACTIONALITY, section 5 allocator example).
///
/// Property (CEP-SMT-01 2.1/5): for every fallible operation,
/// `R = Err => S1 == S0` where the state comparison covers EVERY mutable
/// field relevant to the contract: all bitmap words, the allocation
/// counter, and the scan hint. Checking only the externally visible
/// allocation count is insufficient per section 2.1.
///
/// Model bound: 64 frames (single-word backing), four nondeterministically
/// chosen operations over symbolic arguments.
// CEP:ID: MEM-a19
// CEP:WHAT: Kani harness proving transactionality of every fallible allocator operation per the CEP-SMT-01 transactionality profile.
// CEP:WHY: SOLVER-TOOLING.md section 5 names this exact property for FrameAllocator; the state comparison covers all bitmap words, the counter, and the scan hint as the standard requires, discharging the failed-operation-preserves-state obligation mechanically.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Bounded model: 64 frames, single-word backing, three symbolic operations over symbolic arguments (see verification/smt/ reports).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-pmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json); report in verification/smt/MEM-a19.report.md.
#[kani::proof]
#[kani::unwind(72)]
fn proof_operations_are_transactional() {
    let count: u64 = kani::any();
    kani::assume(count > 0 && count <= 64);
    let mut backing = [0u64; 1];
    let mut allocator =
        FrameAllocator::new(PhysAddr::new(PROOF_BASE), count, &mut backing).unwrap();
    // Establish a non-trivial symbolic state: allocate two frames and free
    // one, so the bitmap, counter, and hint are all exercised.
    let first = allocator.alloc().unwrap();
    let second = allocator.alloc().unwrap();
    allocator.free(first).unwrap();

    let mut step = 0;
    while step < 3 {
        let snapshot_words = allocator.bitmap.words[0];
        let snapshot_allocated = allocator.allocated;
        let snapshot_hint = allocator.scan_hint;

        let operation: u8 = kani::any();
        let argument: u64 = kani::any();
        let result = match operation % 4 {
            0 => allocator
                .free(Frame::new(PROOF_BASE_FRAME + (argument % count.max(1))))
                .map(|_| ()),
            1 => allocator.alloc().map(|frame| frame.number()),
            2 => allocator
                .alloc_contiguous((argument % count.max(1)).max(1))
                .map(|range| range.len()),
            _ => allocator
                .reserve_range(
                    FrameRange::new(
                        Frame::new(PROOF_BASE_FRAME + (argument % count.max(1))),
                        Frame::new(PROOF_BASE_FRAME + count),
                    )
                    .unwrap(),
                )
                .map(|_| ()),
        };
        if result.is_err() {
            // CEP-SMT-01 transactionality predicate over the complete state.
            assert_eq!(
                allocator.bitmap.words[0], snapshot_words,
                "bitmap mutated on Err"
            );
            assert_eq!(
                allocator.allocated, snapshot_allocated,
                "counter mutated on Err"
            );
            assert_eq!(
                allocator.scan_hint, snapshot_hint,
                "scan hint mutated on Err"
            );
        }
        let _ = second;
        step += 1;
    }
}

/// Harness: the cyclic first-free scan returns exactly the two-segment
/// composition it replaced (find_zero(from, limit) or-else find_zero(0, from))
/// over symbolic two-word bitmaps.
///
/// Property (repair equivalence, ticket CEP-11): for every two-word bitmap
/// and every from < limit within capacity,
/// find_zero_cyclic(from, limit) == find_zero(from, limit) | find_zero(0, from).
///
/// Model bound: two bitmap words (128 bits); from and limit symbolic within
/// the two-word window.
// CEP:ID: MEM-a20h
// CEP:WHAT: Kani harness proving the cyclic first-free scan is observably equivalent to the two-segment composition over symbolic two-word bitmaps.
// CEP:WHY: The cyclic scan replaced the allocator's hot allocation path; equivalence over symbolic words, hints, and limits pins the repair to the composition's exact observable contract (standards 61.1 acceptance for a hot-path change).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-pmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json).
#[kani::proof]
#[kani::unwind(16)]
fn proof_cyclic_scan_matches_two_segment() {
    let word_a: u64 = kani::any();
    let word_b: u64 = kani::any();
    let from: u64 = kani::any();
    let limit: u64 = kani::any();
    kani::assume(from < limit && limit <= 128);
    let mut backing = [word_a, word_b];
    let bitmap = Bitmap::new(&mut backing);

    let reference = bitmap
        .find_zero(from, limit)
        .expect("reference bounds are in range")
        .or(bitmap
            .find_zero(0, from)
            .expect("reference bounds are in range"));
    let cyclic = bitmap
        .find_zero_cyclic(from, limit)
        .expect("cyclic bounds are in range");
    assert_eq!(
        cyclic, reference,
        "cyclic scan diverged from the composition"
    );
}

/// Harness: the fused run search returns the lowest origin hosting the run,
/// agreeing with a naive first-fit reference over symbolic single-word
/// bitmaps.
///
/// Property (repair equivalence, ticket CEP-12): for every single-word
/// bitmap and every from <= limit, run_len in 1..=64, find_zero_run(from,
/// run_len, limit) equals the lowest origin in [from, limit - run_len] whose
/// run_is_zero verification passes.
///
/// Model bound: one bitmap word (64 bits); run length 1..=64; window within
/// the word; multi-word windows are covered by the adversarial unit matrix
/// and the declared single-word Kani bound is the refinement gap.
// CEP:ID: MEM-a21h
// CEP:WHAT: Kani harness proving the fused run search agrees with a naive first-fit reference over symbolic single-word bitmaps.
// CEP:WHY: The fused scan replaced the verify-then-restart composition as the contiguous allocation path; agreement with the naive reference over symbolic words pins the lowest-origin contract (standards 61.1 acceptance for a hot-path change).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-pmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json).
#[kani::proof]
#[kani::unwind(72)]
fn proof_fused_run_matches_reference() {
    let word: u64 = kani::any();
    let from: u64 = kani::any();
    let run_len: u64 = kani::any();
    let limit: u64 = kani::any();
    kani::assume(from <= limit && limit <= 64);
    kani::assume(run_len >= 1 && run_len <= 64);
    let mut backing = [word];
    let bitmap = Bitmap::new(&mut backing);

    // Naive first-fit reference using the independent run verifier.
    let mut reference = None;
    let mut origin = from;
    while origin + run_len <= limit {
        if bitmap
            .run_is_zero(origin, run_len)
            .expect("reference bounds are in range")
        {
            reference = Some(origin);
            break;
        }
        origin += 1;
    }
    let fused = bitmap
        .find_zero_run(from, run_len, limit)
        .expect("fused bounds are in range");
    assert_eq!(fused, reference, "fused scan diverged from the reference");
}
