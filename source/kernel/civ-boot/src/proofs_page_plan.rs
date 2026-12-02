// CEP:FILE: source/kernel/civ-boot/src/proofs_page_plan.rs
// CEP:WHAT: The page-plan acceptance harness for the bootloader model: three symbolic mapping intents from the address, length, and permission menus are built into a plan, and acceptance is the exact conjunction of canonicality, alignment, full-range canonicality, write-execute discipline, and pairwise non-overlap, with exact count, page-sum, and order accessors.
// CEP:WHY: design.md 2.2 initial page-table builder and 13.3 W^X verifier make the mapping-plan validation gate a mechanical obligation (standards 54.1 FV prime law), discharged against the shipped builder over bounded symbolic caller intents (threat model TM-2), not against a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: three intents from a five-address menu (two low canonical pages, a misaligned page start, the canonical hole start, the highest page), a three-length menu (empty, one page, two pages), identity physical addresses, and fully symbolic permission bits.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-boot --harness proof_page_plan_wx_and_overlap; per-harness logs at integration in verification/evidence/kani/; status per the proof registry.
// CEP:SECURITY: Harnesses model adversarial caller inputs with kani::any over the declared bounds (security/threat_model.md TM-2).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-boot --harness proof_page_plan_wx_and_overlap
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: intents come from the five-address and three-length menus with identity physical addresses; misaligned physical addresses and larger intent lists are covered by the adversarial unit matrix in tests/boot_tests.rs. Unbounded universality is not claimed and is the declared FV-1 gap.
// CEP:FV-AXIOMS: none
//! The page-plan acceptance harness (see `proofs.rs` for the shared
//! harness codecs).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::page_build::{
    is_canonical, MapIntent, MapPerms, PagePlan, ADDRESS_LIMIT, CANONICAL_HIGH, CANONICAL_SHIFT,
    PAGE_SIZE,
};

/// Intent count of the page-plan harness.
pub(crate) const H4_INTENT_COUNT: usize = 3;
/// Address menu size of the page-plan harness.
pub(crate) const H4_VADDR_COUNT: usize = 5;
/// Address menu of the page-plan harness: two low canonical pages, a
/// misaligned page start, the canonical hole start, and the highest page.
pub(crate) const H4_VADDRS: [u64; H4_VADDR_COUNT] = [
    PAGE_SIZE,
    PAGE_SIZE * 2,
    PAGE_SIZE + 4,
    1u64 << 47,
    u64::MAX - (PAGE_SIZE - 1),
];
/// Length menu size of the page-plan harness.
pub(crate) const H4_LENGTH_COUNT: usize = 3;
/// Length menu of the page-plan harness: empty, one page, two pages.
pub(crate) const H4_LENGTHS: [u64; H4_LENGTH_COUNT] = [0, PAGE_SIZE, PAGE_SIZE * 2];

// CEP:WHAT: Oracle canonicality classification of one address.
// CEP:WHY: The page-plan harness needs an accept condition independent of the builder's own predicate chain; inlining the comparison against the public constants keeps the oracle separate from the shipped decision structure (standards 54.4).
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: The 48-bit canonical constants (CANONICAL_SHIFT, CANONICAL_HIGH).
// CEP:COST: O(1).
// CEP:EVIDENCE: proof_page_plan_wx_and_overlap.
fn h4_canonical(addr: u64) -> bool {
    let high = addr >> CANONICAL_SHIFT;
    high == 0 || high == CANONICAL_HIGH
}

// CEP:WHAT: Oracle full-range canonicality classification of one mapping range.
// CEP:WHY: The plan's range-end law (end at most the address domain top, last byte canonical) must appear in the harness oracle as its own computation, not as a call into the code under proof.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate (u128 arithmetic).
// CEP:ASSUMES: Half-open ranges; an empty range at zero needs no last-byte check.
// CEP:COST: O(1); one u128 addition and one classification.
// CEP:EVIDENCE: proof_page_plan_wx_and_overlap.
fn h4_range_ok(vaddr: u64, length: u64) -> bool {
    let end = u128::from(vaddr) + u128::from(length);
    if end > ADDRESS_LIMIT {
        return false;
    }
    if end == 0 {
        return true;
    }
    h4_canonical((end - 1) as u64)
}

// CEP:WHAT: Oracle per-intent validity (canonical, aligned, range canonical, not write-and-execute) for the identity physical addresses of the page-plan harness.
// CEP:WHY: The harness's accepted-iff condition is the conjunction of these independent checks; phys equals vaddr in this harness so the physical alignment shares the virtual check.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: Identity physical addresses (phys == vaddr); zero length is valid.
// CEP:COST: O(1).
// CEP:EVIDENCE: proof_page_plan_wx_and_overlap.
fn h4_intent_ok(vaddr: u64, length: u64, perms: MapPerms) -> bool {
    if !h4_canonical(vaddr) {
        return false;
    }
    if vaddr % PAGE_SIZE != 0 {
        return false;
    }
    if length % PAGE_SIZE != 0 {
        return false;
    }
    if !h4_range_ok(vaddr, length) {
        return false;
    }
    !(perms.write && perms.execute)
}

// CEP:WHAT: Oracle range-intersection predicate for two mapping intents.
// CEP:WHY: The plan's no-overlap law appears in the harness as its own half-open comparison with the empty-range guard.
// CEP:STATUS: complete
// CEP:FAILURE: none; total predicate.
// CEP:ASSUMES: Half-open ranges; empty ranges never intersect.
// CEP:COST: O(1); two u128 additions and up to four comparisons.
// CEP:EVIDENCE: proof_page_plan_wx_and_overlap.
fn h4_overlap(outer: MapIntent, inner: MapIntent) -> bool {
    if outer.length == 0 || inner.length == 0 {
        return false;
    }
    let outer_end = u128::from(outer.vaddr) + u128::from(outer.length);
    let inner_end = u128::from(inner.vaddr) + u128::from(inner.length);
    u128::from(outer.vaddr) < inner_end && u128::from(inner.vaddr) < outer_end
}

/// Harness: page-plan acceptance. Three symbolic intents (addresses
/// from the five-value menu, lengths from the three-value menu,
/// identity physical addresses, fully symbolic permission bits) are
/// built into a plan: the build succeeds exactly when every intent
/// is canonical, page-aligned in address, length, and physical
/// address, fully canonical in range, and not both writable and
/// executable, and no intent pair overlaps; on success the mapping
/// count, the total page sum, and the declaration-order accessor
/// are exact.
// CEP:ID: CS-e04
// CEP:WHAT: Proves plan acceptance is the exact conjunction of canonicality, alignment, full-range canonicality, write-execute discipline, and pairwise non-overlap, with exact count, page-sum, and order accessors.
// CEP:WHY: Discharges the initial-mapping gate (design.md 2.2 initial page-table builder, 13.3 W^X verifier; CIV-REQ-003): no forged intent list can produce a non-canonical, misaligned, overlapping, or write-and-execute plan, and the consumed plan data is exact.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition fails the harness.
// CEP:ASSUMES: Declared model bound: three intents from a five-address menu (two low canonical pages, a misaligned page start, the canonical hole start, the highest page), a three-length menu (empty, one page, two pages), identity physical addresses, and fully symbolic permission bits.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-boot --harness proof_page_plan_wx_and_overlap; log at integration in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(25)]
fn proof_page_plan_wx_and_overlap() {
    let mut intents = [MapIntent {
        vaddr: 0,
        length: 0,
        phys: 0,
        perms: MapPerms {
            read: false,
            write: false,
            execute: false,
        },
    }; H4_INTENT_COUNT];
    let mut index = 0;
    while index < H4_INTENT_COUNT {
        let vaddr_slot: usize = kani::any();
        kani::assume(vaddr_slot < H4_VADDR_COUNT);
        let length_slot: usize = kani::any();
        kani::assume(length_slot < H4_LENGTH_COUNT);
        let read: bool = kani::any();
        let write: bool = kani::any();
        let execute: bool = kani::any();
        intents[index] = MapIntent {
            vaddr: H4_VADDRS[vaddr_slot],
            length: H4_LENGTHS[length_slot],
            phys: H4_VADDRS[vaddr_slot],
            perms: MapPerms {
                read,
                write,
                execute,
            },
        };
        index += 1;
    }

    let result = PagePlan::build(&intents);

    let ok0 = h4_intent_ok(intents[0].vaddr, intents[0].length, intents[0].perms);
    let ok1 = h4_intent_ok(intents[1].vaddr, intents[1].length, intents[1].perms);
    let ok2 = h4_intent_ok(intents[2].vaddr, intents[2].length, intents[2].perms);
    let disjoint01 = !h4_overlap(intents[0], intents[1]);
    let disjoint02 = !h4_overlap(intents[0], intents[2]);
    let disjoint12 = !h4_overlap(intents[1], intents[2]);
    let expected_ok = ok0 && ok1 && ok2 && disjoint01 && disjoint02 && disjoint12;
    assert_eq!(
        result.is_ok(),
        expected_ok,
        "plan acceptance is not the exact iff of its conditions"
    );
    if let Ok(plan) = result {
        assert_eq!(
            plan.mapping_count(),
            H4_INTENT_COUNT,
            "mapping count mismatch"
        );
        let mut pages: u64 = 0;
        let mut walk = 0;
        while walk < H4_INTENT_COUNT {
            pages = pages.wrapping_add(intents[walk].length / PAGE_SIZE);
            walk += 1;
        }
        assert_eq!(plan.total_pages(), pages, "total page sum mismatch");
        assert_eq!(plan.mapping(0), Some(intents[0]), "order accessor mismatch");
        assert!(plan.mapping(H4_INTENT_COUNT).is_none());
        assert!(is_canonical(plan.mapping(1).unwrap().vaddr));
    }
}
