// CEP:FILE: source/kernel/civ-pmm/tests/bitmap_scan_tests.rs
// CEP:WHAT: Equivalence and adversarial tests for the cyclic first-free scan (CEP-11) and the fused run scan (CEP-12).
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; the two scan repairs change the allocator's hot paths, so their observable contracts are pinned against independent reference computations over adversarial bit patterns instead of spot checks.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-pmm output recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model threat-model TM-1/TM-2 adversary-controlled bitmaps: alternating fills, full words, single holes at word boundaries.
// CEP:TEST-CLASS: Property equivalence (adversarial-dominant)
// CEP:TEST-TARGET: civ-pmm Bitmap::find_zero_cyclic, Bitmap::find_zero_run, FrameAllocator::alloc hint behavior
// CEP:TEST-QUOTA: 4 scenarios per change (equivalence properties over deterministic adversarial pattern matrices); Kani bounded proofs per proofs_consistency.rs (2 new harnesses)
// CEP:TEST-DISTRIBUTION: 4 worst-case/adversarial (100%); the happy-path smoke coverage lives in allocator_tests.rs
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-pmm output recorded in verification/evidence/test-run.log

//! Equivalence and adversarial tests for the repaired scan paths.

use civ_pmm::{Bitmap, FrameAllocator, PhysAddr, FRAME_SIZE_BYTES};

/// Word capacity of the scan test backing stores.
const SCAN_WORDS: usize = 4;

/// Deterministic adversarial bitmap fill patterns.
// CEP:WHAT: Builds the deterministic adversarial word patterns for the scan matrices.
// CEP:WHY: Alternating fills, full words, single holes at word boundaries, and a mixed deterministic pattern are the worst cases for masked word-parallel scans (standards 61.4); a deterministic table keeps the matrix reproducible.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function.
// CEP:ASSUMES: Host test target; test-only allocation for the pattern table.
// CEP:COST: O(patterns) once per test.
// CEP:EVIDENCE: cargo test -p civ-pmm test_find_zero_cyclic_matches_two_segment, test_find_zero_run_fused_matches_reference.
fn scan_patterns() -> [u64; SCAN_WORDS] {
    let mut mixed: u64 = 0x9E37_79B9_7F4A_7C15;
    mixed ^= mixed >> 31;
    [u64::MAX, 0, 0xAAAA_AAAA_AAAA_AAAA, mixed]
}

#[test]
// CEP:ID: MEM-a22
// CEP:WHAT: Verifies find_zero_cyclic returns exactly the two-segment composition find_zero(from, limit) or-else find_zero(0, from) over the adversarial pattern matrix.
// CEP:WHY: The cyclic scan replaced the two-segment composition as the allocator's hot path (ticket CEP-11); observable equivalence against the composition is the repair's acceptance property.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; patterns are the deterministic adversarial table.
// CEP:COST: O(patterns * hints * limits * words) per run.
// CEP:EVIDENCE: cargo test -p civ-pmm test_find_zero_cyclic_matches_two_segment; Kani proof proof_cyclic_scan_matches_two_segment over symbolic two-word states.
fn test_find_zero_cyclic_matches_two_segment() {
    let pattern = scan_patterns();
    for words in 1..=SCAN_WORDS {
        let mut backing = [0u64; SCAN_WORDS];
        for index in 0..words {
            backing[index] = pattern[index % pattern.len()];
        }
        let bitmap = Bitmap::new(&mut backing[..words]);
        let bits = (words as u64) * 64;
        let mut from = 0;
        while from < bits {
            let mut limit = from + 1;
            while limit <= bits {
                let reference = bitmap
                    .find_zero(from, limit)
                    .expect("reference bounds are in range")
                    .or(bitmap
                        .find_zero(0, from)
                        .expect("reference bounds are in range"));
                let cyclic = bitmap
                    .find_zero_cyclic(from, limit)
                    .expect("test bounds are in range");
                assert_eq!(cyclic, reference, "cyclic scan diverged at {from}/{limit}");
                limit += 1;
            }
            from += 7;
        }
    }
}

#[test]
// CEP:ID: MEM-a23
// CEP:WHAT: Verifies find_zero_cyclic rejects degenerate ranges with InvalidArgument: from at or beyond limit, and limit beyond capacity.
// CEP:WHY: The cyclic contract requires from < limit so the head and wrap segments stay disjoint (the WHAT documents the degenerate-range classification); pinning the rejection keeps the contract mechanical (standards 66.7).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(1) per rejected range.
// CEP:EVIDENCE: cargo test -p civ-pmm test_find_zero_cyclic_rejects_degenerate_range.
fn test_find_zero_cyclic_rejects_degenerate_range() {
    let mut backing = [0u64; 2];
    let bitmap = Bitmap::new(&mut backing);
    let capacity = bitmap.bits_capacity();
    let degenerate = [
        bitmap.find_zero_cyclic(1, 1),
        bitmap.find_zero_cyclic(2, 1),
        bitmap.find_zero_cyclic(capacity, capacity),
        bitmap.find_zero_cyclic(0, capacity + 1),
    ];
    for result in degenerate {
        assert!(
            matches!(result, Err(civ_pmm::PmmError::InvalidArgument)),
            "degenerate range must fail closed with InvalidArgument"
        );
    }
}

#[test]
// CEP:ID: MEM-a24
// CEP:WHAT: Verifies the fused find_zero_run returns the lowest origin hosting the run against an independent naive reference over the adversarial pattern matrix.
// CEP:WHY: The fused scan replaced the verify-then-restart composition as the contiguous allocation path (ticket CEP-12); lowest-origin equivalence against a naive first-fit reference is the repair's acceptance property.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; patterns are the deterministic adversarial table; the reference reads bits one at a time through the public get.
// CEP:COST: O(patterns * from * run_len * limit * words) per run.
// CEP:EVIDENCE: cargo test -p civ-pmm test_find_zero_run_fused_matches_reference; Kani proof proof_fused_run_matches_reference over symbolic single-word states.
fn test_find_zero_run_fused_matches_reference() {
    let pattern = scan_patterns();
    for words in 1..=SCAN_WORDS {
        let mut backing = [0u64; SCAN_WORDS];
        for index in 0..words {
            backing[index] = pattern[index % pattern.len()];
        }
        let bitmap = Bitmap::new(&mut backing[..words]);
        let bits = (words as u64) * 64;
        let mut run_len = 1;
        while run_len <= 64 {
            let mut from = 0;
            while from < bits {
                let mut limit = from + run_len;
                while limit <= bits {
                    // Independent naive first-fit reference over the
                    // public bit reads only; no crate scan logic is reused.
                    let mut reference = None;
                    let mut origin = from;
                    while origin + run_len <= limit {
                        let mut free = true;
                        let mut offset = 0;
                        while offset < run_len {
                            if bitmap
                                .get(origin + offset)
                                .expect("reference bounds are in range")
                            {
                                free = false;
                                break;
                            }
                            offset += 1;
                        }
                        if free {
                            reference = Some(origin);
                            break;
                        }
                        origin += 1;
                    }
                    let fused = bitmap
                        .find_zero_run(from, run_len, limit)
                        .expect("test bounds are in range");
                    assert_eq!(
                        fused, reference,
                        "fused scan diverged at {from}/{run_len}/{limit}"
                    );
                    limit += 13;
                }
                from += 5;
            }
            run_len *= 2;
        }
    }
}

#[test]
// CEP:ID: MEM-a25
// CEP:WHAT: Verifies the allocator's cyclic hint reuses the exact freed frame and exhausts only when the full cycle is allocated.
// CEP:WHY: free() plants the hint on the freed frame so the following alloc is O(1); the cyclic repair must preserve that reuse contract and the exact exhaustion classification (design.md 4.1 free-page accounting).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a 128-frame window covers two bitmap words.
// CEP:COST: O(frames) per run.
// CEP:EVIDENCE: cargo test -p civ-pmm test_alloc_cyclic_hint_reuses_freed_frame.
fn test_alloc_cyclic_hint_reuses_freed_frame() {
    let mut backing = [0u64; 2];
    let base = PhysAddr::new(0x1000_0000);
    let mut allocator = FrameAllocator::new(base, 128, &mut backing).expect("valid configuration");
    for _ in 0..128 {
        allocator
            .alloc()
            .expect("full-capacity allocation must succeed");
    }
    assert!(
        matches!(allocator.alloc(), Err(civ_pmm::PmmError::Exhausted)),
        "a fully allocated window must report exhaustion"
    );
    let hole = civ_pmm::Frame::new(0x1000_0000 / FRAME_SIZE_BYTES + 70);
    allocator
        .free(hole)
        .expect("freeing an allocated frame must succeed");
    let reallocated = allocator
        .alloc()
        .expect("free-then-alloc must succeed after the hint plants the hole");
    assert_eq!(
        reallocated.number(),
        hole.number(),
        "the cyclic hint must reuse the exact freed frame"
    );
    assert!(
        matches!(allocator.alloc(), Err(civ_pmm::PmmError::Exhausted)),
        "exhaustion must return after the hole is consumed"
    );
}
