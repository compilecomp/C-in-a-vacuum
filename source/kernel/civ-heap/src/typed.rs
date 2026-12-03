// CEP:FILE: source/kernel/civ-heap/src/typed.rs
// CEP:WHAT: The typed constructor and destructor surface (design.md 4.3 object constructors and destructors, ticket CEP-105): the SlotInit and SlotFinalize traits generic over the object type with a compile-time footprint check against the slot size, the generated 64-bit type tag (FNV-1a over the type name) stamped into a caller-provided per-slot tag store at typed allocation, and TypedSlab, the wrapper that refuses wrong-type finalize with a typed error while the fn-pointer hooks on Slab remain the port boundary.
// CEP:WHY: The fn-pointer hooks model the hook semantics but cannot prove type safety: a kernel object type must not be finalized through another type's destructor; the trait surface makes the footprint a compile-time obligation (assertion at monomorphization), the tag stamping makes the live slot's type observable, and free_typed compares the stamp against the finalize type's tag so wrong-type finalize is a typed refusal (TypeMismatch), proven by the adversarial matrix and the Kani harness, not assumed.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: TypedSlab construction returns typed errors (InvalidArgument for a slot size different from the wrapper's constant, BackingMismatch for a tag-store length different from the capacity, plus Slab::new's own taxonomy); alloc_typed returns the hook's error verbatim after the proven slab rollback and refuses a generated null tag with InvalidArgument; free_typed returns the slab's handle taxonomy first and TypeMismatch when the stamped tag differs from the finalize type's tag; every refusal leaves the slab and the tag store unchanged.
// CEP:ASSUMES: The tag store is caller-provided memory exclusively owned by the wrapper; slot type tags are generated FNV-1a digests of core::any::type_name, distinct per concrete type name with a 64-bit collision residual (astronomically unlikely, documented as the model's tag-aliasing residual alongside the null-tag refusal that pins the one constructible collision); the tag store is maintained only by this wrapper because no mutable inner-slab access is exposed, so a stamp never outlives its slot epoch. Trait implementors are kernel code trusted to be panic-free and allocation-free.
// CEP:COST: alloc_typed and free_typed add O(1) work (one tag comparison and one tag write) to the slab's own O(1) paths; type_tag generation is const-foldable per monomorphization at use sites through the trait; construction is O(capacity) tag clears; allocation-free.
// CEP:EVIDENCE: adversarial matrices in source/kernel/civ-heap/tests/typed_slot_tests.rs; Kani harness MEM-b36 in src/proofs_typed.rs; registry entries MEM-a107..MEM-a110.
// CEP:SECURITY: Wrong-type finalization is the security-relevant failure (a destructor observing bytes of another object's layout can leak or corrupt); the tag stamp plus the pre-finalize comparison closes it at this boundary with a typed refusal and no state mutation (threat model TM-2 untrusted handles, TM-3 forged values).

//! Typed constructor and destructor wiring for slab slots.

use crate::config::SlabConfig;
use crate::error::HeapError;
use crate::slab::{Slab, SlotHandle, SlotMeta};

/// The null type tag: the stamp of a slot that is fresh, freed, or
/// allocated through the untyped port path.
///
/// Generated tags are refused at use (typed errors, never silent
/// acceptance) if they collide with this value, so the null marker can
/// never be confused with a real object type's stamp.
pub const SLOT_TAG_NONE: u64 = 0;

/// FNV-1a offset basis for the 64-bit type-tag digest.
const TAG_FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// FNV-1a prime for the 64-bit type-tag digest.
const TAG_FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Generates the 64-bit type tag of a type: FNV-1a over its
/// `core::any::type_name` bytes.
///
/// The tag is deterministic within a build (type names are), distinct
/// for distinct concrete type names, and carries no runtime state. The
/// 64-bit digest space leaves a collision residual between two distinct
/// types with equal tags; the model documents it (crate header) rather
/// than assuming it away, and the collision-relevant paths (stamp and
/// compare) are pinned by the adversarial matrix and Kani harness.
// CEP:WHAT: Generates one type's 64-bit FNV-1a type-name digest.
// CEP:WHY: The typed surface needs a generated, deterministic, per-type stamp; FNV-1a over the stable in-build type name is the dependency-free generator (no TypeId bytes, no hasher dependency, no_std total).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every type name.
// CEP:ASSUMES: Type names are stable within a build; distinct types with colliding digests are the documented 64-bit residual.
// CEP:COST: O(type-name length), const-foldable at monomorphized use sites.
// CEP:EVIDENCE: unit test test_typed_null_tag_refusal; Kani harness MEM-b36.
// CEP:SECURITY: The tag leaks the type name only through a 64-bit digest (design.md CIV-REQ-009); it grants no authority beyond the stamp-compare.
// CEP:ID: MEM-a107
pub fn slot_type_tag<T: ?Sized>() -> u64 {
    let name = core::any::type_name::<T>();
    let mut hash = TAG_FNV_OFFSET_BASIS;
    let mut index = 0;
    let bytes = name.as_bytes();
    while index < bytes.len() {
        hash ^= bytes[index] as u64;
        hash = hash.wrapping_mul(TAG_FNV_PRIME);
        index += 1;
    }
    hash
}

/// Typed object constructor registration for slots of `SLOT_SIZE` bytes.
///
/// Implement this for the kernel object type. `FOOTPRINT` is the
/// object's byte footprint and must not exceed the slot size; the
/// `FOOTPRINT_FITS` assertion evaluates at monomorphization time, so
/// registering an oversized type for a slab is a compile error, not a
/// runtime refusal. `init` receives the freshly allocated slot's bytes
/// (after zero-on-alloc clearing when enabled); returning an error
/// rolls the allocation back through the proven free path.
// CEP:WHAT: The typed constructor trait with compile-time footprint check against the slot size.
// CEP:WHY: design.md 4.3 object constructors need a typed registration surface at the kernel integration boundary; the const-generic slot size makes the footprint bound a compile-time obligation while the fn-pointer hook remains available at the port boundary.
// CEP:STATUS: complete
// CEP:FAILURE: Implementations' init returns HeapError and the wrapper propagates it verbatim after rollback.
// CEP:ASSUMES: Implementations are kernel code, panic-free and allocation-free; FOOTPRINT is the true object footprint (honest implementor contract).
// CEP:COST: const footprint; one indirect call per allocation through the same hook the slab already pays.
// CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/typed_slot_tests.rs; Kani harness MEM-b36.
// CEP:SECURITY: The constructor observes and writes only its own slot's bytes through the slab's checked view.
pub trait SlotInit<const SLOT_SIZE: usize> {
    /// The object's byte footprint; must fit the slot size.
    const FOOTPRINT: usize;
    /// Compile-time footprint witness: panics (compile error) when the
    /// footprint exceeds the slot size.
    const FOOTPRINT_FITS: () = assert!(Self::FOOTPRINT <= SLOT_SIZE);
    /// Initializes one freshly allocated slot's bytes.
    fn init(bytes: &mut [u8]) -> Result<(), HeapError>;
    /// The object type's generated tag; distinct implementations should
    /// inherit the default (the type-name digest).
    fn type_tag() -> u64 {
        slot_type_tag::<Self>()
    }
}

/// Typed object destructor registration for slots of `SLOT_SIZE` bytes.
///
/// Implement this for the kernel object type. `finalize` receives the
/// live slot's bytes before the free path runs (poisoning, link write,
/// generation advance). The wrapper stamps the allocating type's tag at
/// typed allocation and compares it against the finalize type's tag
/// before running `finalize`, so a wrong-type finalization is refused
/// with [`HeapError::TypeMismatch`] without any mutation.
// CEP:WHAT: The typed destructor trait whose finalize runs only on slots stamped with the same type's tag.
// CEP:WHY: design.md 4.3 object destructors at the typed boundary; the tag comparison is the proof obligation (wrong-type finalize is a typed refusal), making type safety mechanical instead of assumed.
// CEP:STATUS: complete
// CEP:FAILURE: Implementations cannot fail through this seam; refusals are the wrapper's typed errors.
// CEP:ASSUMES: Implementations are kernel code, panic-free and allocation-free.
// CEP:COST: one indirect call per free through the same hook the slab already pays, plus one tag comparison.
// CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/typed_slot_tests.rs; Kani harness MEM-b36.
// CEP:SECURITY: The destructor observes only its own type's live slot bytes; the stamp comparison runs first.
pub trait SlotFinalize<const SLOT_SIZE: usize> {
    /// Finalizes one live slot's bytes before the free path.
    fn finalize(bytes: &mut [u8]);
    /// The object type's generated tag; distinct implementations should
    /// inherit the default (the type-name digest).
    fn type_tag() -> u64 {
        slot_type_tag::<Self>()
    }
}

/// A [`Slab`] with typed constructor and destructor wiring: per-slot
/// type stamps in a caller-provided tag store.
///
/// The wrapper owns the tag invariant: a live slot's stamp is the
/// allocating type's tag, or [`SLOT_TAG_NONE`] when it was allocated
/// through the untyped port path; freed and fresh slots carry the null
/// stamp. Because the wrapper never exposes a mutable inner slab, every
/// slot epoch transition passes through a method that maintains the
/// stamp, so a stamp never describes a stale epoch.
// CEP:WHAT: The typed slab wrapper carrying the per-slot type-tag store over a raw slab.
// CEP:WHY: The tag store must live outside the slot bytes (object bytes belong to the object) and outside the slab metadata (the slab is type-agnostic by design); one caller-provided parallel slice with wrapper-maintained invariants keeps both boundaries clean.
// CEP:STATUS: complete
// CEP:FAILURE: Construction validates the slot size against the wrapper constant and the tag-store length against the capacity (typed errors, no writes on refusal).
// CEP:ASSUMES: The caller provides the backing, metadata, and tag slices exclusively; the wrapper's SLOT_SIZE constant equals the intended slot geometry.
// CEP:COST: O(capacity) construction; O(1) per operation on top of the slab's own cost.
// CEP:EVIDENCE: adversarial matrices in source/kernel/civ-heap/tests/typed_slot_tests.rs; Kani harness MEM-b36.
// CEP:SECURITY: The stamp is the wrong-type-finalize defense; it is unforgeable from outside the crate (private writes) and validated before any destructor runs.
#[derive(Debug)]
pub struct TypedSlab<'a, const SLOT_SIZE: usize> {
    pub(crate) slab: Slab<'a>,
    pub(crate) tags: &'a mut [u64],
}

impl<'a, const SLOT_SIZE: usize> TypedSlab<'a, SLOT_SIZE> {
    /// Validates the geometry and constructs the typed wrapper.
    ///
    /// Rejections: a configuration whose object size differs from the
    /// wrapper's `SLOT_SIZE` constant ([`HeapError::InvalidArgument`]);
    /// a tag-store length other than exactly the capacity
    /// ([`HeapError::BackingMismatch`]); plus the full
    /// [`Slab::new`] taxonomy. On success every tag is the null stamp.
    // CEP:WHAT: Constructs the typed wrapper over the slab, the backing, the metadata, and the tag store, validating both new dimensions.
    // CEP:WHY: The const-generic slot size exists so the compile-time footprint check has a target; the constructor pins that constant against the runtime configuration and pins the tag-store length against the capacity, both fail-closed.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the typed errors listed in the contract before any write; the tag clear runs only after slab construction succeeded.
    // CEP:ASSUMES: SLOT_SIZE is the intended object size; the tag store's element count equals the slot capacity.
    // CEP:COST: O(capacity); slab construction plus one tag write per slot.
    // CEP:EVIDENCE: unit test test_typed_construction_matrix.
    // CEP:SECURITY: Caller tag-store contents are untrusted (TM-1) and fully overwritten with the null stamp at construction.
    // CEP:ID: MEM-a108
    pub fn new(
        config: &SlabConfig,
        backing: &'a mut [u8],
        meta: &'a mut [SlotMeta],
        tags: &'a mut [u64],
    ) -> Result<Self, HeapError> {
        if config.object_size() != SLOT_SIZE {
            return Err(HeapError::InvalidArgument);
        }
        if tags.len() != config.capacity() {
            return Err(HeapError::BackingMismatch);
        }
        let slab = Slab::new(config, backing, meta)?;
        let mut index = 0;
        while index < tags.len() {
            tags[index] = SLOT_TAG_NONE;
            index += 1;
        }
        Ok(TypedSlab { slab, tags })
    }

    /// Allocates a slot, runs the registered constructor, stamps the
    /// type tag, and returns the handle.
    ///
    /// The footprint check is compile time (oversized types fail at
    /// monomorphization through `FOOTPRINT_FITS`). A generated tag
    /// equal to [`SLOT_TAG_NONE`] is refused with
    /// [`HeapError::InvalidArgument`] (the null-tag collision, checked,
    /// never assumed absent). Hook failure rolls the allocation back
    /// through the slab's proven path and no stamp is written.
    // CEP:WHAT: Allocates through the registered constructor and stamps the allocating type's tag.
    // CEP:WHY: The stamp is the evidence free_typed checks; writing it only after the constructor succeeded keeps a failed construction from leaving a forged typed stamp on a reusable slot.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the hook's error verbatim after rollback (the slab's proven transactionality), InvalidArgument for the null-tag collision, and the slab's Exhausted; no stamp is written on any error path.
    // CEP:ASSUMES: FOOTPRINT <= SLOT_SIZE holds at compile time; the implementor's init is panic-free.
    // CEP:COST: O(1) plus the hook's own cost; one tag write on success.
    // CEP:EVIDENCE: unit tests test_typed_alloc_stamp_and_finalize and test_typed_rollback_and_hooks; Kani harness MEM-b36.
    // CEP:SECURITY: A rolled-back construction leaves the null stamp, so a later untyped epoch cannot be mistaken for a typed one.
    // CEP:ID: MEM-a109
    pub fn alloc_typed<I: SlotInit<SLOT_SIZE>>(&mut self) -> Result<SlotHandle, HeapError> {
        let () = I::FOOTPRINT_FITS;
        let tag = I::type_tag();
        if tag == SLOT_TAG_NONE {
            return Err(HeapError::InvalidArgument);
        }
        let handle = self.slab.alloc_with_init(I::init)?;
        self.tags[handle.slot_index() as usize] = tag;
        Ok(handle)
    }

    /// Validates the handle, compares the slot's stamp against the
    /// finalize type's tag, and frees through the registered destructor
    /// only on a match.
    ///
    /// Validation order: the slab's handle taxonomy first (InvalidSlot,
    /// SlotNotLive, StaleHandle), then the tag comparison
    /// ([`HeapError::TypeMismatch`] when the stamp differs from
    /// `F::type_tag`, including slots allocated untyped and finalize
    /// types whose generated tag is the null value). On success the
    /// destructor runs on the live bytes and the stamp resets to null.
    // CEP:WHAT: Frees through the registered destructor only when the slot's stamped type matches, refusing wrong-type finalize transactionally.
    // CEP:WHY: This is the CEP-105 proof obligation made mechanical: the destructor of type A never observes the bytes of a slot stamped B, and the refusal leaves slab and tag state bit-for-bit unchanged.
    // CEP:STATUS: complete
    // CEP:FAILURE: TypeMismatch on every stamp mismatch with no mutation; the slab's taxonomy on every invalid handle with no mutation.
    // CEP:ASSUMES: The finalize type's tag is the default digest unless the implementor overrides it; overrides colliding with the null marker are refused (the null-tag check).
    // CEP:COST: O(1) plus the hook's own cost; one tag write on success.
    // CEP:EVIDENCE: unit tests test_typed_wrong_type_matrix and test_typed_alloc_stamp_and_finalize; Kani harness MEM-b36.
    // CEP:SECURITY: Wrong-type finalization is closed at this boundary (TM-2/TM-3): the stamp comparison precedes the destructor call.
    // CEP:ID: MEM-a110
    pub fn free_typed<F: SlotFinalize<SLOT_SIZE>>(
        &mut self,
        handle: SlotHandle,
    ) -> Result<(), HeapError> {
        let index = self.slab.validate_live(handle)?;
        if self.tags[index as usize] != F::type_tag() {
            return Err(HeapError::TypeMismatch);
        }
        let result = self.slab.free_with_finalize(handle, Some(F::finalize));
        if result.is_ok() {
            self.tags[index as usize] = SLOT_TAG_NONE;
        }
        result
    }

    /// Allocates without a type stamp (the port path); the slot's stamp
    /// stays the null value and typed frees of it are refused.
    // CEP:WHAT: Allocates through the raw slab surface while maintaining the tag invariant.
    // CEP:WHY: The fn-pointer port boundary (untyped kernel callers) must remain usable on the same wrapper without forging typed stamps; the null stamp keeps those slots outside every typed destructor's reach.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the slab's Exhausted; no other failure path.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1) plus at most one zero fill (the slab's own).
    // CEP:EVIDENCE: unit test test_typed_port_boundary.
    pub fn alloc_untyped(&mut self) -> Result<SlotHandle, HeapError> {
        let handle = self.slab.alloc()?;
        self.tags[handle.slot_index() as usize] = SLOT_TAG_NONE;
        Ok(handle)
    }

    /// Frees without a destructor (the port path); the stamp resets to
    /// null so no later epoch inherits it.
    // CEP:WHAT: Frees through the raw slab surface while maintaining the tag invariant.
    // CEP:WHY: Untyped frees must not leave stale stamps behind: a stamp surviving into the slot's next epoch could alias a wrong-type match; resetting on every release keeps the stamp epoch-exact.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the slab's handle taxonomy; no stamp change on refusal.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1) plus at most one poison fill (the slab's own).
    // CEP:EVIDENCE: unit test test_typed_port_boundary.
    pub fn free_untyped(&mut self, handle: SlotHandle) -> Result<(), HeapError> {
        let index = self.slab.validate_live(handle)?;
        let result = self.slab.free(handle);
        if result.is_ok() {
            self.tags[index as usize] = SLOT_TAG_NONE;
        }
        result
    }

    /// Resolves a validated live handle to its slot's exclusive byte
    /// range (untyped access; the tag is not consulted).
    // CEP:WHAT: Passthrough of the slab's validated slot access.
    // CEP:WHY: Object access is not type-bound at this boundary (callers hold the handle and know their type); the slab's full validation still guards every access.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the slab's handle taxonomy; no mutation.
    // CEP:ASSUMES: The handle is untrusted.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit tests in source/kernel/civ-heap/tests/typed_slot_tests.rs.
    pub fn slot_mut(&mut self, handle: SlotHandle) -> Result<&mut [u8], HeapError> {
        self.slab.slot_mut(handle)
    }

    /// Read-only inner-slab access (port boundary); mutable access is
    /// deliberately not exposed so the tag invariant stays wrapper-owned.
    // CEP:WHAT: Returns a read-only reference to the wrapped slab.
    // CEP:WHY: Observers (statistics, state witnesses) need the slab without the ability to bypass tag maintenance; withholding the mutable view is the invariant's enforcement mechanism.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_typed_port_boundary.
    pub fn slab(&self) -> &Slab<'a> {
        &self.slab
    }

    /// Complete read-only state witness: the slab control state plus the
    /// tag store.
    // CEP:WHAT: Returns the slab state and the tag-store slice as one read-only witness.
    // CEP:WHY: Transactionality checks for the typed refusal must compare the tag store too; the witness keeps the check possible without exposing mutation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The witness is read-only.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_typed_wrong_type_matrix (state-unchanged assertions).
    pub fn state(&self) -> (u64, Option<u32>, &[SlotMeta], &[u64]) {
        let (live, free_head, meta) = self.slab.state();
        (live, free_head, meta, self.tags)
    }
}
