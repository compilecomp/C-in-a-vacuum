// CEP:FILE: source/kernel/civ-vmm/tests/vmm_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix part one for the virtual memory manager: the entry codec over every flag combination in the known-bit space plus unknown-bit rejection, the address validation surface (canonicality, decomposition, alignment, pool exclusion, flag refusals), and the map/unmap/protect transactional suite (double-map byte equality, unmap absent, protect absent, exact round-trips, error Display totality).
// CEP:WHY: Standards 61.1 (the happy path is a lie) and 61.4 (reality curve) require worst-case-dominant coverage; design.md 4.5 obligations (no invalid page-table entry, no unauthorized mapping, no stale mapping after required invalidation) make forged encodings, non-canonical addresses, misaligned arguments, pool-aliased physical addresses, and double maps the properties that must be pinned before the kernel trusts the mapping boundary.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-vmm output recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model threat-model TM-2 adversaries: forged encodings, non-canonical and misaligned addresses, pool-aliasing physical addresses, and double maps.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-vmm entry codec, MapFlags, canonical addresses, AddressSpace 4 KiB operations
// CEP:TEST-QUOTA: 3 named scenario families in this file (codec matrix, address matrix, transactional suite) plus 3 in tests/vmm_mapping_tests.rs; Kani bounded proofs per src/proofs.rs (6 harnesses); targeted fuzz harness deferred to the cep_hunt infrastructure (ticket CEP-90), with Kani bounded proofs as the declared substitute within their bounds
// CEP:TEST-DISTRIBUTION: dominated by worst-case and adversarial scenarios; happy paths appear only as round-trip baselines inside adversarial families
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3, 50 tests per confirmed bug)
// CEP:TEST-EVIDENCE: cargo test -p civ-vmm output recorded in verification/evidence/test-run.log

//! Adversarial tests for the codec, address, and 4 KiB mapping surface.

use civ_vmm::addr::{is_canonical, VaIndex, HIGH_BIT, LA57_HIGH_BIT, LARGE_PAGE_OFFSET_MASK};
use civ_vmm::arena::{PageTableArena, ROOT_TABLE_INDEX};
use civ_vmm::entry::{
    decode, encode, EMPTY_ENTRY, ENTRIES_PER_TABLE, FLAG_MASK, TABLE_FRAME_BYTES,
};
use civ_vmm::error::VmmError;
use civ_vmm::flags::MapFlags;
use civ_vmm::space::AddressSpace;

/// Tables in the standard test arena: the root plus enough free tables for
/// two independent 4 KiB walks.
const TEST_TABLES: usize = 8;
/// Read-write-present leaf flags used as the baseline mapping.
const RW_FLAGS: MapFlags = MapFlags {
    present: true,
    writable: true,
    user: false,
    accessed: false,
    dirty: false,
    no_execute: false,
    large_page: false,
};
/// Read-write-present leaf flags with accessed and dirty pre-set (the
/// legal pre-marked combination).
const AD_FLAGS: MapFlags = MapFlags {
    present: true,
    writable: true,
    user: false,
    accessed: true,
    dirty: true,
    no_execute: false,
    large_page: false,
};
/// Dirty-without-accessed: the refused combination.
const DIRTY_NO_ACCESS: MapFlags = MapFlags {
    present: true,
    writable: true,
    user: false,
    accessed: false,
    dirty: true,
    no_execute: false,
    large_page: false,
};
/// Not-present-but-writable: the legal transition encoding.
const TRANSITION_FLAGS: MapFlags = MapFlags {
    present: false,
    writable: true,
    user: false,
    accessed: false,
    dirty: false,
    no_execute: false,
    large_page: false,
};
/// A canonical 4 KiB-aligned page in the low half.
const VA_PAGE: u64 = 0x0000_0000_0000_1000;
/// The next 4 KiB page after VA_PAGE (same page table).
const VA_PAGE_NEXT: u64 = VA_PAGE + TABLE_FRAME_BYTES;
/// A misaligned variant of VA_PAGE.
const VA_PAGE_MISALIGNED: u64 = VA_PAGE + 1;
/// The canonical upper-half base (bits 48..=63 all ones).
const VA_HIGH: u64 = 0xFFFF_8000_0000_0000;
/// Just above the low canonical half: bit 47 set, upper bits clear.
const VA_NON_CANONICAL: u64 = 0x0000_8000_0000_0000;
/// A 4 KiB-aligned physical page above the pool of the standard arena.
const PA_4K: u64 = 0x0000_0000_0001_0000;
/// A misaligned variant of PA_4K.
const PA_4K_MISALIGNED: u64 = PA_4K + 1;
/// A physical address inside the page-table pool (frame one).
const PA_IN_POOL: u64 = TABLE_FRAME_BYTES;
/// A 2 MiB-aligned physical address inside the page-table pool (the root
/// PML4 frame base).
const PA_IN_POOL_2M: u64 = TABLE_FRAME_BYTES * ROOT_TABLE_INDEX as u64;
/// A physical address with bits above the encodable window.
const PA_OVERFLOW: u64 = u64::MAX;
/// Number of one-bit flag combinations below and including bit 7.
const FLAG_COMBO_SPAN: u64 = 128;
/// Mask of the low 48 address bits.
const LOW_BITS_MASK: u64 = (1u64 << HIGH_BIT) - 1;
/// Mask of the low 57 address bits (the five-level walk region).
const LOW_BITS_MASK_57: u64 = (1u64 << LA57_HIGH_BIT) - 1;
/// An entry with a set bit outside the known flag set (bit 8).
const RAW_UNKNOWN_BIT: u64 = 1u64 << 8;
/// An entry with a set bit in the 52..62 range (bit 52).
const RAW_HIGH_BIT: u64 = 1u64 << 52;
/// Every error variant, for the Display totality check.
const ALL_ERRORS: [VmmError; 15] = [
    VmmError::InvalidArgument,
    VmmError::NonCanonical,
    VmmError::Unaligned,
    VmmError::InvalidAddress,
    VmmError::InvalidFlags,
    VmmError::ReservedFlags,
    VmmError::InvalidEntry,
    VmmError::DoubleMap,
    VmmError::Overlap,
    VmmError::GranularityMismatch,
    VmmError::NotMapped,
    VmmError::ArenaExhausted,
    VmmError::TableNotAllocated,
    VmmError::PaInPool,
    VmmError::TlbFull,
];
/// Allocated tables of a fresh arena (the root).
const ROOT_ALLOCATED: u64 = 1;

/// Builds an address space over a leaked backing of the given table count.
// CEP:WHAT: Builds a fresh address space over leaked test memory.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned table memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: O(words) per build (the arena zeroing pass).
// CEP:EVIDENCE: cargo test -p civ-vmm; results recorded in verification/evidence/test-run.log.
fn build_space(tables: usize) -> AddressSpace<'static> {
    let words = tables * ENTRIES_PER_TABLE;
    let backing: &'static mut [u64] = Box::leak(vec![EMPTY_ENTRY; words].into_boxed_slice());
    AddressSpace::new(PageTableArena::new(backing).expect("test arena must be valid"))
}

/// Copies the whole backing for byte-equality transactionality asserts.
// CEP:WHAT: Backing snapshot helper.
// CEP:WHY: Transactionality properties compare every table word across a refused operation.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-side allocation only.
// CEP:COST: O(words) per snapshot.
// CEP:EVIDENCE: cargo test -p civ-vmm transactional suite.
fn snapshot(space: &AddressSpace<'_>) -> Vec<u64> {
    space.arena().backing().to_vec()
}

/// Reports whether a raw flag value carries bits outside the known set.
// CEP:WHAT: Unknown-bit predicate for the codec matrix.
// CEP:WHY: The matrix's expected outcome is derived from the same mask the codec documents.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: FLAG_MASK is the known set.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-vmm codec matrix.
fn has_unknown_bits(raw: u64) -> bool {
    (raw & !FLAG_MASK) != 0
}

#[test]
// CEP:ID: MEM-c01
// CEP:WHAT: Exercises the entry codec over every flag combination in the known-bit space (round-trips, refused combinations, transition encodings), rejects unknown bits in both decode directions, and renders every error variant.
// CEP:WHY: design.md 4.5 no invalid page-table entry; the codec is the single entry authority, so its exactness and its fail-closed boundary must be pinned across the whole encodable space (standards 61.1 adversarial dominance).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; FLAG_MASK is the known-bit set.
// CEP:COST: O(128) combinations plus O(1) boundary cases.
// CEP:EVIDENCE: cargo test -p civ-vmm test_entry_codec_matrix; results recorded in verification/evidence/test-run.log.
fn test_entry_codec_matrix() {
    let mut raw: u64 = 0;
    while raw < FLAG_COMBO_SPAN {
        let decoded = MapFlags::from_raw(raw);
        if has_unknown_bits(raw) {
            assert_eq!(decoded.unwrap_err(), VmmError::ReservedFlags);
        } else {
            let flags = decoded.expect("known bits must decode");
            assert_eq!(flags.to_raw(), raw, "flag round-trip must be exact");
            if flags.validate().is_ok() {
                let entry = encode(PA_4K, flags).expect("validated flags must encode");
                assert_eq!(
                    decode(entry).expect("minted entry must decode"),
                    (PA_4K, flags)
                );
            } else {
                assert_eq!(encode(PA_4K, flags).unwrap_err(), VmmError::InvalidFlags);
            }
        }
        raw += 1;
    }

    assert_eq!(
        MapFlags::from_raw(RAW_UNKNOWN_BIT).unwrap_err(),
        VmmError::ReservedFlags,
        "bit 8 is outside the known set"
    );
    assert_eq!(
        decode(RAW_HIGH_BIT).unwrap_err(),
        VmmError::ReservedFlags,
        "bit 52 is outside the known set"
    );
    assert_eq!(
        decode(FLAG_MASK).expect("the known set itself decodes"),
        (
            EMPTY_ENTRY,
            MapFlags {
                present: true,
                writable: true,
                user: true,
                accessed: true,
                dirty: true,
                no_execute: true,
                large_page: true
            }
        )
    );
    assert_eq!(
        decode(TRANSITION_FLAGS.to_raw()).expect("transition encodings decode"),
        (0, TRANSITION_FLAGS),
        "not-present-but-writable is a legal decoding"
    );
    assert_eq!(
        encode(PA_4K, DIRTY_NO_ACCESS).unwrap_err(),
        VmmError::InvalidFlags,
        "dirty without accessed must be refused at the minting gate"
    );
    assert_eq!(
        encode(PA_4K_MISALIGNED, RW_FLAGS).unwrap_err(),
        VmmError::InvalidAddress,
        "a misaligned physical address must be refused, not truncated"
    );
    assert_eq!(
        encode(PA_OVERFLOW, RW_FLAGS).unwrap_err(),
        VmmError::InvalidAddress,
        "a beyond-52-bit physical address must be refused"
    );
    for err in ALL_ERRORS {
        assert!(
            !format!("{err}").is_empty(),
            "every variant must render a non-empty message"
        );
    }
}

#[test]
// CEP:ID: MEM-c02
// CEP:WHAT: Exercises the canonical predicate at the four boundary addresses plus arbitrary bit patterns, the decomposition and recomposition exactness, and every address- and flag-based refusal of the mapping operations (non-canonical, misaligned va, misaligned or unencodable or pool-aliased pa, refused flag arguments).
// CEP:WHY: design.md 4.5 no unauthorized mapping: the argument gate is the only place an untrusted address can be stopped, so every refusal classification must be pinned (standards 61.1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the standard eight-table arena.
// CEP:COST: O(1) per classification.
// CEP:EVIDENCE: cargo test -p civ-vmm test_address_validation_matrix; results recorded in verification/evidence/test-run.log.
fn test_address_validation_matrix() {
    assert!(is_canonical(0));
    assert!(is_canonical(VA_HIGH));
    assert!(is_canonical(u64::MAX));
    assert!(
        !is_canonical(VA_NON_CANONICAL),
        "bit 47 set with clear upper bits"
    );
    assert!(!is_canonical(VA_HIGH - 1), "upper-half just below the base");
    assert!(
        !is_canonical(VA_NON_CANONICAL + 1),
        "bit 47 set with one upper bit clear"
    );

    let decomposed = VaIndex::from_va(VA_PAGE);
    assert_eq!(decomposed.pml4, 0);
    assert_eq!(decomposed.pdpt, 0);
    assert_eq!(decomposed.pd, 0);
    assert_eq!(decomposed.pt, 1);
    assert_eq!(decomposed.offset, 0);
    assert_eq!(VaIndex::from_va(VA_PAGE_NEXT).pt, 2);
    for va in [0, VA_PAGE, VA_HIGH, u64::MAX, VA_NON_CANONICAL] {
        let index = VaIndex::from_va(va);
        assert!(index.pml5 < ENTRIES_PER_TABLE as u16);
        assert!(index.pml4 < ENTRIES_PER_TABLE as u16);
        assert!(index.pdpt < ENTRIES_PER_TABLE as u16);
        assert!(index.pd < ENTRIES_PER_TABLE as u16);
        assert!(index.pt < ENTRIES_PER_TABLE as u16);
        // The recomposition is the 57-bit inverse (MEM-a68): it names the
        // low-57-bit address the five fields encode, and its low 48 bits
        // agree with the 4-level view of the same address.
        assert_eq!(
            index.to_va(),
            va & LOW_BITS_MASK_57,
            "the decomposition round-trip is exact at the 57-bit width"
        );
        assert_eq!(
            index.to_va() & LOW_BITS_MASK,
            va & LOW_BITS_MASK,
            "the 4-level view of the recomposition is exact"
        );
    }

    let mut space = build_space(TEST_TABLES);
    assert_eq!(
        space.map_4k(VA_NON_CANONICAL, PA_4K, RW_FLAGS).unwrap_err(),
        VmmError::NonCanonical
    );
    assert_eq!(
        space
            .map_4k(VA_PAGE_MISALIGNED, PA_4K, RW_FLAGS)
            .unwrap_err(),
        VmmError::Unaligned
    );
    assert_eq!(
        space
            .map_4k(VA_PAGE, PA_4K_MISALIGNED, RW_FLAGS)
            .unwrap_err(),
        VmmError::InvalidAddress
    );
    assert_eq!(
        space.map_4k(VA_PAGE, PA_OVERFLOW, RW_FLAGS).unwrap_err(),
        VmmError::InvalidAddress
    );
    assert_eq!(
        space.map_4k(VA_PAGE, PA_IN_POOL, RW_FLAGS).unwrap_err(),
        VmmError::PaInPool,
        "mapping a page-table frame as data must be refused"
    );
    assert_eq!(
        space.map_4k(VA_PAGE, PA_4K, DIRTY_NO_ACCESS).unwrap_err(),
        VmmError::InvalidFlags
    );
    assert_eq!(
        space.map_4k(VA_PAGE, PA_4K, AD_FLAGS).unwrap(),
        (),
        "accessed-and-dirty pre-marking is legal"
    );
    assert_eq!(
        space.map_4k(VA_PAGE_NEXT, PA_4K, TRANSITION_FLAGS).unwrap(),
        (),
        "a transition encoding occupies a slot exactly like a present one"
    );
    let large_argument = MapFlags {
        present: true,
        writable: true,
        user: false,
        accessed: false,
        dirty: false,
        no_execute: false,
        large_page: true,
    };
    assert_eq!(
        space
            .map_4k(VA_PAGE_NEXT + TABLE_FRAME_BYTES, PA_4K, large_argument)
            .unwrap_err(),
        VmmError::InvalidFlags,
        "the granularity is structural and must not arrive as a flag"
    );
    assert_eq!(
        space.map_2m(VA_PAGE, PA_4K, RW_FLAGS).unwrap_err(),
        VmmError::Unaligned,
        "a 2 MiB map needs a 2 MiB-aligned virtual address"
    );
    assert_eq!(
        space.map_2m(VA_HIGH, PA_4K, RW_FLAGS).unwrap_err(),
        VmmError::InvalidAddress,
        "a 2 MiB map needs a 2 MiB-aligned physical address"
    );
    assert_eq!(
        space
            .map_2m(VA_HIGH & !LARGE_PAGE_OFFSET_MASK, PA_IN_POOL_2M, RW_FLAGS)
            .unwrap_err(),
        VmmError::PaInPool,
        "a 2 MiB-aligned pool frame must be refused as a data page"
    );
    assert_eq!(
        space.unmap_4k(VA_NON_CANONICAL).unwrap_err(),
        VmmError::NonCanonical
    );
    assert_eq!(
        space.unmap_4k(VA_PAGE_MISALIGNED).unwrap_err(),
        VmmError::Unaligned
    );
    assert_eq!(space.query(VA_NON_CANONICAL), None);
    assert_eq!(
        space.query(VA_PAGE),
        Some((PA_4K, AD_FLAGS)),
        "query must see the mapping the matrix installed"
    );
}

#[test]
// CEP:ID: MEM-c03
// CEP:WHAT: Exercises the 4 KiB transactional suite: double-map refusal with every backing word unchanged, unmap absent and protect absent classifications, exact map/unmap and protect round-trips with accounting returning to baseline, and the two-pages-in-one-table accounting branch.
// CEP:WHY: design.md 4.5 no unauthorized mapping and mapping correctness; transactionality (refused operations leave byte-identical state) is the property that makes every refusal safe to retry (standards 61.1, 66.7).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; the standard eight-table arena.
// CEP:COST: O(words) snapshot comparisons per refusal.
// CEP:EVIDENCE: cargo test -p civ-vmm test_map_unmap_protect_transactional; Kani proofs proof_map_unmap_inverse, proof_double_map_is_transactional.
fn test_map_unmap_protect_transactional() {
    let mut space = build_space(TEST_TABLES);
    let baseline = space.arena().allocated_count();
    assert_eq!(baseline, ROOT_ALLOCATED, "the root is the only allocation");
    space
        .map_4k(VA_PAGE, PA_4K, RW_FLAGS)
        .expect("fresh map must succeed");
    assert_eq!(space.query(VA_PAGE), Some((PA_4K, RW_FLAGS)));
    assert_eq!(space.arena().allocated_count(), baseline + 3);

    let before = snapshot(&space);
    assert_eq!(
        space
            .map_4k(VA_PAGE, PA_4K + TABLE_FRAME_BYTES, AD_FLAGS)
            .unwrap_err(),
        VmmError::DoubleMap,
        "mapping over a present leaf must be refused"
    );
    for (index, word) in snapshot(&space).iter().enumerate() {
        assert_eq!(
            *word, before[index],
            "a refused map must not write anything"
        );
    }
    assert_eq!(space.arena().allocated_count(), baseline + 3);

    assert_eq!(
        space.unmap_4k(VA_PAGE_NEXT).unwrap_err(),
        VmmError::NotMapped,
        "unmap of an absent page must be classified"
    );
    assert_eq!(
        space.protect(VA_PAGE_NEXT, RW_FLAGS).unwrap_err(),
        VmmError::NotMapped,
        "protect of an absent page must be classified"
    );
    assert_eq!(
        space.query(VA_PAGE),
        Some((PA_4K, RW_FLAGS)),
        "failed operations must leave the mapping intact"
    );

    let replacement = MapFlags {
        present: true,
        writable: false,
        user: true,
        accessed: true,
        dirty: false,
        no_execute: true,
        large_page: false,
    };
    let old_flags = space
        .protect(VA_PAGE, replacement)
        .expect("protect must succeed");
    assert_eq!(old_flags, RW_FLAGS, "protect must return the old flags");
    assert_eq!(space.query(VA_PAGE), Some((PA_4K, replacement)));
    assert_eq!(
        space.tlb().pending_count(),
        1,
        "protect queues exactly one event"
    );

    let unmapped = space.unmap_4k(VA_PAGE).expect("unmap must succeed");
    assert_eq!(
        unmapped,
        (PA_4K, replacement),
        "unmap returns the exact final mapping"
    );
    assert_eq!(space.query(VA_PAGE), None);
    assert_eq!(
        space.arena().allocated_count(),
        baseline,
        "unmap must release every empty intermediate"
    );
    assert_eq!(
        space.tlb().pending_count(),
        2,
        "each mutation queued one event"
    );

    space
        .map_4k(VA_PAGE, PA_4K, RW_FLAGS)
        .expect("remap after full unmap");
    space
        .map_4k(VA_PAGE_NEXT, PA_4K + TABLE_FRAME_BYTES, RW_FLAGS)
        .expect("second page");
    assert_eq!(space.arena().allocated_count(), baseline + 3);
    let first = space.unmap_4k(VA_PAGE).expect("first of two");
    assert_eq!(first, (PA_4K, RW_FLAGS));
    assert_eq!(
        space.arena().allocated_count(),
        baseline + 3,
        "one remaining leaf must keep the intermediates allocated"
    );
    let second = space.unmap_4k(VA_PAGE_NEXT).expect("second of two");
    assert_eq!(second, (PA_4K + TABLE_FRAME_BYTES, RW_FLAGS));
    assert_eq!(space.arena().allocated_count(), baseline);
    let invariant = space.arena().allocated_count() + space.arena().free_popcount();
    assert_eq!(invariant, TEST_TABLES as u64, "accounting must never drift");
}
