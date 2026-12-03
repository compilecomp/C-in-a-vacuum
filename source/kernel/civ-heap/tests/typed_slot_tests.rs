// CEP:FILE: source/kernel/civ-heap/tests/typed_slot_tests.rs
// CEP:WHAT: Adversarial regression matrices for the typed constructor and destructor surface (ticket CEP-105): construction validation of the slot-size constant and tag-store length, tag stamping at typed allocation with correct finalization, wrong-type and untyped finalization refusals with transactional state, the null-tag collision refusal, constructor rollback and hook ordering against the security modes, and the untyped port boundary's stamp maintenance.
// CEP:WHY: Standards 61.1 and 61.3 require the CEP-105 type-safety obligation to be pinned by executable evidence: a destructor must never observe another type's object bytes, and every refusal must leave the slab and the tag store bit-for-bit unchanged.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Host test target. The compile-time footprint check (FOOTPRINT_FITS) is a monomorphization-time assertion and is exercised by the Kani harness MEM-b36 and by this suite's footprint-diverse types; a compile-fail test would need the trybuild infrastructure (not a workspace dependency) and is therefore covered by proof and use-site evidence.
// CEP:COST: offline; runtime cost irrelevant (evidence generation).
// CEP:EVIDENCE: cargo test -p civ-heap (recorded in verification/evidence/); Kani harness MEM-b36.
// CEP:SECURITY: Scenarios model threat-model TM-2/TM-3 adversaries: forged u64 handles, wrong-type destructors, untyped-slot destructor attempts, and the null-tag collision.
// CEP:TEST-CLASS: Integration (adversarial-dominant)
// CEP:TEST-TARGET: civ-heap typed slot surface
// CEP:TEST-QUOTA: 6 scenario suites in this file (MEM-c27..MEM-c32)
// CEP:TEST-DISTRIBUTION: 6 adversarial suites (100%): validation matrices, refusals, boundaries, and hook ordering; happy-path behavior is asserted only as the baseline of each adversarial matrix
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-heap output recorded in verification/evidence/test-run.log

//! Adversarial matrices for the typed slot surface.

use civ_heap::{
    slot_type_tag, HeapError, SlabConfig, SlotFinalize, SlotHandle, SlotInit, SlotMeta, TypedSlab,
    POISON_BYTE, SLOT_TAG_NONE,
};

/// Test slab object size (the typed constant).
const TP_SIZE: usize = 32;
/// Test slab slot capacity.
const TP_SLOTS: usize = 8;
/// Test slab backing length.
const TP_BACKING: usize = TP_SIZE * TP_SLOTS;
/// Constructor marker of the first proof type.
const ALPHA_INIT: u8 = 0xC5;
/// Destructor marker of the first proof type.
const ALPHA_FINAL: u8 = 0x5C;
/// Constructor marker of the second proof type.
const BETA_INIT: u8 = 0x3B;
/// Destructor marker of the second proof type.
const BETA_FINAL: u8 = 0xB3;
/// Caller fill byte for the tag store and backing.
const FILL_BYTE: u8 = 0xFF;
/// Width of the free-list link inside a slot.
const LINK_WIDTH: usize = 8;

/// The first proof kernel object type (full footprint).
struct KernelAlpha;

impl SlotInit<TP_SIZE> for KernelAlpha {
    const FOOTPRINT: usize = TP_SIZE;
    fn init(bytes: &mut [u8]) -> Result<(), HeapError> {
        bytes[LINK_WIDTH] = ALPHA_INIT;
        Ok(())
    }
}

impl SlotFinalize<TP_SIZE> for KernelAlpha {
    fn finalize(bytes: &mut [u8]) {
        bytes[TP_SIZE - 1] = ALPHA_FINAL;
    }
}

/// The second proof kernel object type (partial footprint).
struct KernelBeta;

impl SlotInit<TP_SIZE> for KernelBeta {
    const FOOTPRINT: usize = 8;
    fn init(bytes: &mut [u8]) -> Result<(), HeapError> {
        bytes[LINK_WIDTH] = BETA_INIT;
        Ok(())
    }
}

impl SlotFinalize<TP_SIZE> for KernelBeta {
    fn finalize(bytes: &mut [u8]) {
        bytes[TP_SIZE - 1] = BETA_FINAL;
    }
}

/// A constructor whose initialization fails after a partial write.
struct FailingInit;

impl SlotInit<TP_SIZE> for FailingInit {
    const FOOTPRINT: usize = TP_SIZE;
    fn init(bytes: &mut [u8]) -> Result<(), HeapError> {
        bytes[LINK_WIDTH] = ALPHA_INIT;
        Err(HeapError::InvalidArgument)
    }
}

impl SlotFinalize<TP_SIZE> for FailingInit {
    fn finalize(bytes: &mut [u8]) {
        bytes[TP_SIZE - 1] = ALPHA_FINAL;
    }
}

/// A type whose overridden tag collides with the null marker.
struct NullTagType;

impl SlotInit<TP_SIZE> for NullTagType {
    const FOOTPRINT: usize = TP_SIZE;
    fn init(bytes: &mut [u8]) -> Result<(), HeapError> {
        bytes[LINK_WIDTH] = ALPHA_INIT;
        Ok(())
    }
    fn type_tag() -> u64 {
        SLOT_TAG_NONE
    }
}

impl SlotFinalize<TP_SIZE> for NullTagType {
    fn finalize(bytes: &mut [u8]) {
        bytes[TP_SIZE - 1] = ALPHA_FINAL;
    }
    fn type_tag() -> u64 {
        SLOT_TAG_NONE
    }
}

/// Builds a typed test slab.
// CEP:WHAT: Constructs the standard typed test slab over caller-owned arrays.
// CEP:WHY: The adversarial suites need one shared, valid geometry so failures localize to the behavior under test.
// CEP:STATUS: complete
// CEP:FAILURE: Panics only on an invalid test geometry, which is a broken test, never a code-path result.
// CEP:ASSUMES: The slices have the exact test geometry.
// CEP:COST: O(TP_SLOTS).
// CEP:EVIDENCE: cargo test -p civ-heap.
fn build_typed<'a>(
    backing: &'a mut [u8],
    meta: &'a mut [SlotMeta],
    tags: &'a mut [u64],
    zero_on_alloc: bool,
    poison_on_free: bool,
) -> TypedSlab<'a, TP_SIZE> {
    let config = SlabConfig::new(TP_SIZE, TP_SLOTS, zero_on_alloc, poison_on_free)
        .expect("test configuration must be valid");
    TypedSlab::<TP_SIZE>::new(&config, backing, meta, tags).expect("test geometry must be valid")
}

/// Snapshots the typed control state for transactional comparisons.
// CEP:WHAT: Copies the slab control state and the tag store into an owned value.
// CEP:WHY: Byte-identity checks for the typed refusal must compare the tag store as well as the slab state.
// CEP:STATUS: complete
// CEP:FAILURE: none; total function over the declared geometry.
// CEP:ASSUMES: The typed slab has TP_SLOTS slots.
// CEP:COST: O(TP_SLOTS).
// CEP:EVIDENCE: cargo test -p civ-heap.
fn typed_state(
    typed: &TypedSlab<TP_SIZE>,
) -> (u64, Option<u32>, [SlotMeta; TP_SLOTS], [u64; TP_SLOTS]) {
    let (live, free_head, meta, tags) = typed.state();
    let mut meta_copy = [SlotMeta::empty(); TP_SLOTS];
    let mut tags_copy = [SLOT_TAG_NONE; TP_SLOTS];
    let mut index = 0;
    while index < TP_SLOTS {
        meta_copy[index] = meta[index];
        tags_copy[index] = tags[index];
        index += 1;
    }
    (live, free_head, meta_copy, tags_copy)
}

// CEP:ID: MEM-c27
// CEP:WHAT: Rejects a configuration whose object size differs from the wrapper's slot-size constant, a tag store longer or shorter than the capacity, and the inherited slab geometry rejections; zeroes caller tag garbage at construction; and accepts the exact geometry.
// CEP:WHY: Guards the fail-closed typed construction boundary (TM-1/TM-2): the compile-time footprint check is anchored to the wrapper constant, so a mismatched runtime configuration must be a typed refusal, and caller tag memory must never surface as a type stamp.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap.
#[test]
fn test_typed_construction_matrix() {
    let mut backing = [0u8; TP_BACKING];
    let mut meta = [SlotMeta::empty(); TP_SLOTS];
    let mut tags = [0xDEAD_BEEF_u64; TP_SLOTS];
    let wrong_size = SlabConfig::new(TP_SIZE + 8, TP_SLOTS, false, false);
    let result = TypedSlab::<TP_SIZE>::new(
        &wrong_size.expect("config"),
        &mut backing,
        &mut meta,
        &mut tags,
    );
    assert!(
        matches!(result, Err(HeapError::InvalidArgument)),
        "slot size must match the wrapper constant"
    );
    let config = SlabConfig::new(TP_SIZE, TP_SLOTS, false, false).expect("config");
    let result =
        TypedSlab::<TP_SIZE>::new(&config, &mut backing, &mut meta, &mut tags[..TP_SLOTS - 1]);
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "short tag store"
    );
    let mut long_tags = [0u64; TP_SLOTS + 1];
    let result = TypedSlab::<TP_SIZE>::new(&config, &mut backing, &mut meta, &mut long_tags);
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "long tag store"
    );
    let result = TypedSlab::<TP_SIZE>::new(
        &config,
        &mut backing[..TP_BACKING - 1],
        &mut meta,
        &mut tags,
    );
    assert!(
        matches!(result, Err(HeapError::BackingMismatch)),
        "the slab geometry rejections are inherited"
    );
    let typed = TypedSlab::<TP_SIZE>::new(&config, &mut backing, &mut meta, &mut tags)
        .expect("exact geometry must construct");
    let (_, _, _, tags_after) = typed_state(&typed);
    let mut index = 0;
    while index < TP_SLOTS {
        assert_eq!(
            tags_after[index], SLOT_TAG_NONE,
            "caller tag garbage must be zeroed"
        );
        index += 1;
    }
    assert_ne!(
        slot_type_tag::<KernelAlpha>(),
        slot_type_tag::<KernelBeta>(),
        "distinct proof types must generate distinct tags"
    );
}

// CEP:ID: MEM-c28
// CEP:WHAT: Pins the stamping and finalization contract: typed allocation stamps the allocating type's generated tag, untyped allocation stamps the null marker, matching finalize runs the destructor on the live bytes and clears the stamp, a rolled-back constructor leaves no stamp, and the read-only slab view exposes the counters.
// CEP:WHY: Guards the CEP-105 evidence chain end to end: the stamp written at allocation is exactly the value the matching destructor checks, so type safety is observed, not assumed.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the backing array outlives the typed slab via block scoping.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b36.
#[test]
fn test_typed_alloc_stamp_and_finalize() {
    let mut backing = [FILL_BYTE; TP_BACKING];
    let mut meta = [SlotMeta::empty(); TP_SLOTS];
    let mut tags = [0u64; TP_SLOTS];
    let destructor_probe;
    {
        let mut typed = build_typed(&mut backing, &mut meta, &mut tags, true, false);
        let handle = typed
            .alloc_typed::<KernelAlpha>()
            .expect("typed allocation");
        let slot = typed.slot_mut(handle).expect("live handle");
        assert_eq!(
            slot[LINK_WIDTH], ALPHA_INIT,
            "constructor writes are visible"
        );
        assert_eq!(
            typed.state().3[handle.slot_index() as usize],
            slot_type_tag::<KernelAlpha>(),
            "the stamp is the allocating type's tag"
        );
        destructor_probe = Some(handle.slot_index() as usize * TP_SIZE + TP_SIZE - 1);
        typed
            .free_typed::<KernelAlpha>(handle)
            .expect("matching type must finalize");
        assert_eq!(typed.state().3[handle.slot_index() as usize], SLOT_TAG_NONE);
    }
    let destructor_probe = destructor_probe.expect("the typed allocation ran");
    assert_eq!(
        backing[destructor_probe], ALPHA_FINAL,
        "the destructor ran before release"
    );
    let mut untyped_backing = [FILL_BYTE; TP_BACKING];
    let mut untyped_meta = [SlotMeta::empty(); TP_SLOTS];
    let mut untyped_tags = [0u64; TP_SLOTS];
    {
        let mut typed = build_typed(
            &mut untyped_backing,
            &mut untyped_meta,
            &mut untyped_tags,
            true,
            false,
        );
        let untyped = typed.alloc_untyped().expect("untyped allocation");
        assert_eq!(
            typed.state().3[untyped.slot_index() as usize],
            SLOT_TAG_NONE,
            "the untyped path stamps the null marker"
        );
        let result = typed.free_typed::<KernelBeta>(untyped);
        assert_eq!(
            result,
            Err(HeapError::TypeMismatch),
            "an untyped slot is outside every typed destructor's reach"
        );
        typed.free_untyped(untyped).expect("untyped free");
        assert_eq!(typed.slab().live_count(), 0);
    }
    let mut backing = [FILL_BYTE; TP_BACKING];
    let mut meta = [SlotMeta::empty(); TP_SLOTS];
    let mut tags = [0u64; TP_SLOTS];
    {
        let mut typed = build_typed(&mut backing, &mut meta, &mut tags, false, false);
        let before = typed_state(&typed);
        let result = typed.alloc_typed::<FailingInit>();
        assert_eq!(
            result,
            Err(HeapError::InvalidArgument),
            "the hook error must propagate verbatim"
        );
        let after = typed_state(&typed);
        assert_eq!(after.0, before.0, "rollback restores the live count");
        assert_eq!(after.3, before.3, "a failed constructor leaves no stamp");
        let next = typed
            .alloc_typed::<KernelBeta>()
            .expect("the slot is reusable");
        assert_eq!(
            next.slot_index(),
            0,
            "the rolled-back slot is at the list head"
        );
        let stale_epoch = SlotHandle::pack(next.slot_index(), next.generation() - 1);
        let result = typed.free_typed::<KernelBeta>(stale_epoch);
        assert_eq!(
            result,
            Err(HeapError::StaleHandle),
            "taxonomy precedes the tag check"
        );
    }
}

// CEP:ID: MEM-c29
// CEP:WHAT: Pins the wrong-type refusals: a live slot stamped Alpha freed through Beta's destructor is refused with TypeMismatch and bit-identical slab and tag state (the slot stays live and frees correctly afterward), stale and forged handles are classified by the slab taxonomy before the tag check, a multi-epoch slot carries its current epoch's stamp, and cross-instance handles fail through the wrong slab's validation.
// CEP:WHY: Guards the CEP-105 proof obligation (wrong-type finalize is a typed refusal) over the observable state, including the authority model for handles from another typed slab (TM-3).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap; Kani harness MEM-b36.
#[test]
fn test_typed_wrong_type_matrix() {
    let mut backing = [FILL_BYTE; TP_BACKING];
    let mut meta = [SlotMeta::empty(); TP_SLOTS];
    let mut tags = [0u64; TP_SLOTS];
    let mut typed = build_typed(&mut backing, &mut meta, &mut tags, false, false);
    let handle = typed
        .alloc_typed::<KernelAlpha>()
        .expect("typed allocation");
    let before = typed_state(&typed);
    let result = typed.free_typed::<KernelBeta>(handle);
    assert_eq!(result, Err(HeapError::TypeMismatch), "wrong-type refusal");
    assert_eq!(
        typed_state(&typed),
        before,
        "the refusal must leave slab and tag state bit-identical"
    );
    typed
        .free_typed::<KernelAlpha>(handle)
        .expect("the slot stays live after the refusal");
    let beta_epoch = typed
        .alloc_typed::<KernelBeta>()
        .expect("same slot, new epoch");
    assert_eq!(beta_epoch.slot_index(), handle.slot_index());
    let result = typed.free_typed::<KernelAlpha>(beta_epoch);
    assert_eq!(
        result,
        Err(HeapError::TypeMismatch),
        "the current epoch's stamp is Beta"
    );
    let stale = SlotHandle::from_raw(handle.as_raw());
    let result = typed.free_typed::<KernelAlpha>(stale);
    assert_eq!(
        result,
        Err(HeapError::StaleHandle),
        "the prior epoch is stale"
    );
    let forged = SlotHandle::from_raw(u64::MAX);
    let result = typed.free_typed::<KernelAlpha>(forged);
    assert_eq!(result, Err(HeapError::InvalidSlot), "forged handle");
    typed
        .free_typed::<KernelBeta>(beta_epoch)
        .expect("the matching type frees the current epoch");
    let untyped_epoch = typed
        .alloc_untyped()
        .expect("untyped epoch on the same slot");
    let result = typed.free_typed::<KernelAlpha>(untyped_epoch);
    assert_eq!(
        result,
        Err(HeapError::TypeMismatch),
        "an untyped epoch is outside every typed destructor's reach"
    );
    let mut other_backing = [FILL_BYTE; TP_BACKING];
    let mut other_meta = [SlotMeta::empty(); TP_SLOTS];
    let mut other_tags = [0u64; TP_SLOTS];
    let mut other = build_typed(
        &mut other_backing,
        &mut other_meta,
        &mut other_tags,
        false,
        false,
    );
    let foreign = other
        .alloc_typed::<KernelAlpha>()
        .expect("foreign allocation");
    let result = typed.free_typed::<KernelAlpha>(foreign);
    assert!(
        matches!(
            result,
            Err(HeapError::InvalidSlot) | Err(HeapError::SlotNotLive) | Err(HeapError::StaleHandle)
        ),
        "a foreign slab's handle fails this slab's validation: {foreign:?}"
    );
    let result = other.free_typed::<KernelBeta>(foreign);
    assert_eq!(
        result,
        Err(HeapError::TypeMismatch),
        "cross-instance wrong type"
    );
}

// CEP:ID: MEM-c30
// CEP:WHAT: Pins the null-tag collision refusal: a registered type whose tag equals the null marker is refused at typed allocation with no state change, and its destructor never matches a stamped slot.
// CEP:WHY: The null marker distinguishes untyped slots; a generated digest equal to it is the one constructible collision in the tag scheme, and the model refuses it typed instead of assuming it absent (standards 66.2).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap.
#[test]
fn test_typed_null_tag_refusal() {
    let mut backing = [FILL_BYTE; TP_BACKING];
    let mut meta = [SlotMeta::empty(); TP_SLOTS];
    let mut tags = [0u64; TP_SLOTS];
    let mut typed = build_typed(&mut backing, &mut meta, &mut tags, false, false);
    let before = typed_state(&typed);
    let result = typed.alloc_typed::<NullTagType>();
    assert_eq!(
        result,
        Err(HeapError::InvalidArgument),
        "the null-tag collision must be refused typed"
    );
    assert_eq!(
        typed_state(&typed),
        before,
        "the refusal must not mutate state"
    );
    let stamped = typed
        .alloc_typed::<KernelAlpha>()
        .expect("typed allocation");
    let result = typed.free_typed::<NullTagType>(stamped);
    assert_eq!(
        result,
        Err(HeapError::TypeMismatch),
        "a null-tag destructor never matches a stamped slot"
    );
    typed
        .free_typed::<KernelAlpha>(stamped)
        .expect("the matching type still frees");
}

// CEP:ID: MEM-c31
// CEP:WHAT: Pins the hook ordering against the security modes: zero-on-alloc clears before the constructor runs, the constructor's writes survive into the live slot, the destructor runs before the poison fill (the pattern overwrites the marker) with poison on, and the marker survives release with poison off.
// CEP:WHY: design.md 1.3 and 4.3 ordering contracts for constructors and destructors apply unchanged on the typed surface; the typed wrapper must not reorder the slab's proven sequence.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target; the backing array outlives the typed slab via block scoping.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap.
#[test]
fn test_typed_rollback_and_hooks() {
    let mut backing = [FILL_BYTE; TP_BACKING];
    let mut meta = [SlotMeta::empty(); TP_SLOTS];
    let mut tags = [0u64; TP_SLOTS];
    {
        let mut typed = build_typed(&mut backing, &mut meta, &mut tags, true, true);
        let handle = typed
            .alloc_typed::<KernelAlpha>()
            .expect("typed allocation");
        let slot = typed.slot_mut(handle).expect("live handle");
        let mut offset = 0;
        while offset < TP_SIZE {
            if offset == LINK_WIDTH {
                assert_eq!(
                    slot[offset], ALPHA_INIT,
                    "the constructor wrote after the zeroing"
                );
            } else {
                assert_eq!(
                    slot[offset], 0,
                    "zero-on-alloc must precede the constructor"
                );
            }
            offset += 1;
        }
        let _ = slot;
        typed
            .free_typed::<KernelAlpha>(handle)
            .expect("matching type must free");
        let start = handle.slot_index() as usize * TP_SIZE;
        let mut offset = start + LINK_WIDTH;
        while offset < start + TP_SIZE {
            assert_eq!(
                backing[offset], POISON_BYTE,
                "poison must follow the destructor at offset {offset}"
            );
            offset += 1;
        }
    }
    let mut backing = [FILL_BYTE; TP_BACKING];
    let mut meta = [SlotMeta::empty(); TP_SLOTS];
    let mut tags = [0u64; TP_SLOTS];
    {
        let mut typed = build_typed(&mut backing, &mut meta, &mut tags, false, false);
        let handle = typed
            .alloc_typed::<KernelAlpha>()
            .expect("typed allocation");
        typed
            .free_typed::<KernelAlpha>(handle)
            .expect("matching type must free");
        let offset = handle.slot_index() as usize * TP_SIZE + TP_SIZE - 1;
        assert_eq!(
            backing[offset], ALPHA_FINAL,
            "the destructor marker survives release with poison off"
        );
    }
}

// CEP:ID: MEM-c32
// CEP:WHAT: Pins the untyped port boundary: alloc_untyped and free_untyped maintain the null-stamp invariant across LIFO reuse, free_untyped refuses stale and forged handles through the slab taxonomy, untyped access through slot_mut revalidates the handle, and the state witness exposes the tag store.
// CEP:WHY: The fn-pointer port path must remain usable on the typed wrapper without forging stamps; the invariant (a freed slot's stamp is null) is what keeps a later epoch's typed check honest.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-heap.
#[test]
fn test_typed_port_boundary() {
    let mut backing = [FILL_BYTE; TP_BACKING];
    let mut meta = [SlotMeta::empty(); TP_SLOTS];
    let mut tags = [0u64; TP_SLOTS];
    let mut typed = build_typed(&mut backing, &mut meta, &mut tags, false, false);
    let first = typed.alloc_typed::<KernelAlpha>().expect("typed epoch");
    typed
        .free_untyped(first)
        .expect("untyped free of a typed slot");
    assert_eq!(
        typed.state().3[first.slot_index() as usize],
        SLOT_TAG_NONE,
        "an untyped free must reset the stamp"
    );
    let stale_result = typed.free_untyped(first);
    assert_eq!(
        stale_result,
        Err(HeapError::SlotNotLive),
        "double free refused"
    );
    let second = typed.alloc_untyped().expect("LIFO reuse of the freed slot");
    assert_eq!(second.slot_index(), first.slot_index());
    assert_eq!(second.generation(), first.generation() + 1);
    let slot = typed.slot_mut(second).expect("untyped access revalidates");
    slot[LINK_WIDTH] = ALPHA_INIT;
    let forged = SlotHandle::from_raw(0xABCD_EF12_0000_0009);
    let result = typed.free_untyped(forged);
    assert_eq!(result, Err(HeapError::InvalidSlot), "forged handle refused");
    let (live, free_head, _, _) = typed.state();
    assert_eq!(
        live,
        typed.slab().live_count(),
        "the witness agrees with the slab"
    );
    assert_eq!(free_head, typed.slab().state().1);
    let third = typed
        .alloc_typed::<KernelBeta>()
        .expect("typed epoch after untyped");
    assert_eq!(
        third.slot_index(),
        1,
        "the live untyped slot is skipped by the next allocation"
    );
    typed
        .free_typed::<KernelBeta>(third)
        .expect("the new typed epoch finalizes with its own type");
    typed
        .free_untyped(second)
        .expect("the untyped slot still frees untyped");
    assert_eq!(typed.slab().live_count(), 0);
    assert_eq!(typed.slab().free_count(), typed.slab().capacity());
}
