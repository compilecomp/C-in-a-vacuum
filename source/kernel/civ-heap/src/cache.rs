// CEP:FILE: source/kernel/civ-heap/src/cache.rs
// CEP:WHAT: The per-class slab cache front end (design.md 4.3 size-class allocator, ticket CEP-106): HeapTicket, the routing token pairing a class index with a slot handle; and CacheFrontEnd, the construction that carves one caller-provided arena and metadata slice into one Slab per SizeClassTable class (exact lengths, zero-capacity classes disabled) plus the size-class routing of alloc, free, and slot access (the aggregate statistics live in cache_stats.rs).
// CEP:WHY: design.md 4.3 requires a size-class allocator front end owning the per-class slabs with aggregate statistics; carving one caller-provided arena into per-class regions with exact-length validation (the crate's backing-store provider model, no dependencies, no growth) makes the front end's geometry static and provable, while routing through SizeClassTable keeps every request classified by the proven minimal-covering rule.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Construction returns typed errors (InvalidArgument for an all-zero capacity table, Overflow for domain-exceeding total geometry, BackingMismatch for arena or metadata lengths that differ from the exact carvable sums and for a u32::MAX capacity whose demanded arena no caller can provide; the separate above-ceiling InvalidArgument arm is retained defense for a widened table type, unreachable from the u32 capacity input per standards 23.7) and writes nothing before validation passes; routing returns the size-class rejections (ZeroSizedRequest, RequestTooLarge naming the large-object route, ticket CEP-104), the class-full refusal (Exhausted, including classes configured with zero capacity), and the free taxonomy (InvalidClass for classes outside the table, SlotNotLive for tickets naming a disabled class, and the slab's InvalidSlot, SlotNotLive, StaleHandle).
// CEP:ASSUMES: The caller provides the arena and metadata exclusively for the front end's lifetime (enforced by the mutable borrows carved into per-class slab regions); the per-class capacity table is the caller's static memory budget (no growth path exists by design: class-full fails closed). A front-end ticket's authority is the named class's slab validation: presenting one class's live handle under another class's name exercises that class's own slab validation (the same per-instance authority model as presenting one Slab's handle to another Slab), and the cross-class misroute of a valid ticket is the documented TM-3 authority residual.
// CEP:COST: construction is O(class_count + total capacity) (validation plus the per-class slab free-list builds); alloc, free, and slot access are the class slab's own O(1); the routing classification is the size-class table's O(log request); allocation-free.
// CEP:EVIDENCE: adversarial matrices in source/kernel/civ-heap/tests/cache_frontend_tests.rs; Kani harnesses MEM-b37 and MEM-b38 in src/proofs_cache.rs; registry entries MEM-a111..MEM-a114.
// CEP:SECURITY: Requests and tickets are untrusted (threat model TM-2, TM-3); every route validates the class index and every slab operation validates the full handle before any byte is touched.

//! Per-class slab cache front end: ticket and routing.

use crate::classes::SizeClassTable;
use crate::error::HeapError;
use crate::slab::{Slab, SlotHandle, SlotMeta};

/// An opaque front-end ticket: the routing class plus the class slab's
/// slot handle.
///
/// Tickets are issued by [`crate::CacheFrontEnd::alloc`] and presented
/// back to free and access. The class component selects the slab; the
/// handle component carries the generational slot authority of that
/// slab. Forged tickets fail closed at the class check
/// ([`HeapError::InvalidClass`]) or inside the named slab's handle
/// validation.
// CEP:WHAT: The front-end routing token pairing a class index with a slot handle.
// CEP:WHY: The front end routes by size class, so its allocation reference must name both the class and the slot; keeping the pair opaque (private fields) leaves forging as the only path to a mismatched pair, and every mismatch is caught by the class check or the named slab's validation.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The encoding is validated only at routing time; the type accepts any pair by design (TM-3 adversary model).
// CEP:COST: O(1); Copy type with no drop glue.
// CEP:EVIDENCE: unit test test_frontend_free_and_validation.
// CEP:SECURITY: The ticket carries allocation authority scoped to its class slab; it leaks no front-end internals beyond what a successful validation returns.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct HeapTicket {
    pub(crate) class: u32,
    pub(crate) handle: SlotHandle,
}

impl HeapTicket {
    /// Rebuilds a ticket from parts; every pair is a legal encoding.
    // CEP:WHAT: Rebuilds a ticket from an untrusted class index and slot handle.
    // CEP:WHY: Tickets cross subsystem boundaries as parts; one explicit reconstruction constructor marks the untrusted boundary while free and slot_mut validate every component at routing time.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function by design.
    // CEP:ASSUMES: Both parts are untrusted; validation happens at routing.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_frontend_free_and_validation (forged class and mismatched pair scenarios).
    #[inline]
    pub const fn from_parts(class: u32, handle: SlotHandle) -> Self {
        Self { class, handle }
    }

    /// Class index component of the ticket.
    // CEP:WHAT: Extracts the class index from the ticket.
    // CEP:WHY: The routing bounds check needs the class; extraction here keeps the encoding defined in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_frontend_free_and_validation.
    #[inline]
    pub const fn class(&self) -> u32 {
        self.class
    }

    /// Slot handle component of the ticket.
    // CEP:WHAT: Extracts the slot handle from the ticket.
    // CEP:WHY: The named class's slab validation consumes the handle; the accessor keeps the encoding defined in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: unit test test_frontend_free_and_validation.
    #[inline]
    pub const fn handle(&self) -> SlotHandle {
        self.handle
    }
}

/// The per-class slab cache front end over one caller-provided arena.
// CEP:WHAT: The front end owning one Slab per size class, carved from one caller-provided arena and metadata slice.
// CEP:WHY: design.md 4.3 size-class allocator: centralizing the per-class slab ownership and routing in one checked boundary replaces the caller-by-caller slab construction and accounting the ticket names as the gap.
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed error instead of panicking; failed operations leave the front end's slabs unchanged.
// CEP:ASSUMES: The slabs array holds exactly one entry per class; a None entry is a class configured with zero capacity (disabled, class-full by construction).
// CEP:COST: See the per-operation blocks; allocation-free.
// CEP:EVIDENCE: adversarial matrices in source/kernel/civ-heap/tests/cache_frontend_tests.rs; Kani harnesses MEM-b37 and MEM-b38.
// CEP:SECURITY: The front end is the kernel's class-routing allocation boundary; requests and tickets are untrusted and validated at every hop.
#[derive(Debug)]
pub struct CacheFrontEnd<'a> {
    pub(crate) slabs: [Option<Slab<'a>>; SizeClassTable::CLASS_COUNT as usize],
}

impl<'a> CacheFrontEnd<'a> {
    /// Validates the capacity table and lengths, then carves the arena
    /// and metadata slice into one slab per class.
    ///
    /// Rejections (all before any write): any per-class capacity above
    /// the slot-index ceiling ([`HeapError::InvalidArgument`]); a
    /// capacity table with no enabled class
    /// ([`HeapError::InvalidArgument`]); an arena or metadata length that
    /// differs from the exact required sum ([`HeapError::BackingMismatch`]);
    /// a total geometry that exceeds the u64 or usize domain
    /// ([`HeapError::Overflow`], retained defense on 64-bit hosts). A
    /// capacity of zero disables its class: no slab is carved and
    /// allocation to that class fails closed with [`HeapError::Exhausted`].
    // CEP:WHAT: Constructs the front end by validating the per-class capacity table and carving the arena and metadata into per-class slab regions with exact lengths.
    // CEP:WHY: One construction gate validates the whole static geometry (per-class capacities, exact arena and metadata sums) so every later operation relies on proven-valid slabs; the exact-sum rule (not "at least") keeps no slack bytes that could alias into class arithmetic, mirroring Slab::new's discipline at the front-end scale.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the typed errors listed in the contract; validation performs no writes; carving aborts on the first slab rejection with the partially carved slabs dropped (the arena borrow is not returned on failure, so no partially initialized front end can exist).
    // CEP:ASSUMES: The capacity table's units are slots per class; the arena length must be the exact sum of class size times capacity over enabled classes.
    // CEP:COST: O(class count) validation with checked arithmetic plus the per-class O(capacity) slab free-list builds; no allocation.
    // CEP:EVIDENCE: unit test test_frontend_construction_matrix; Kani harness MEM-b38.
    // CEP:SECURITY: Capacity tables and slice lengths are untrusted (TM-1/TM-2); every slab overwrites its metadata at construction, so caller memory never surfaces as live allocation state.
    // CEP:ID: MEM-a111
    pub fn new(
        arena: &'a mut [u8],
        meta: &'a mut [SlotMeta],
        class_capacities: &[u32; SizeClassTable::CLASS_COUNT as usize],
        zero_on_alloc: bool,
        poison_on_free: bool,
    ) -> Result<Self, HeapError> {
        let mut any_enabled = false;
        let mut required_len = 0u64;
        let mut required_meta = 0u64;
        let mut class = 0;
        while class < SizeClassTable::CLASS_COUNT as usize {
            let capacity = class_capacities[class];
            if capacity as usize > crate::config::SlabConfig::SLOT_INDEX_LIMIT {
                return Err(HeapError::InvalidArgument);
            }
            let object_size = SizeClassTable::object_size_for_class(class as u32)?;
            let region = match (object_size as u64).checked_mul(capacity as u64) {
                Some(region) => region,
                None => return Err(HeapError::Overflow),
            };
            required_len = match required_len.checked_add(region) {
                Some(sum) => sum,
                None => return Err(HeapError::Overflow),
            };
            required_meta = match required_meta.checked_add(capacity as u64) {
                Some(sum) => sum,
                None => return Err(HeapError::Overflow),
            };
            if capacity > 0 {
                any_enabled = true;
            }
            class += 1;
        }
        if !any_enabled {
            return Err(HeapError::InvalidArgument);
        }
        let required_len = match usize::try_from(required_len) {
            Ok(required_len) => required_len,
            Err(_) => return Err(HeapError::Overflow),
        };
        if arena.len() != required_len {
            return Err(HeapError::BackingMismatch);
        }
        if meta.len() != required_meta as usize {
            return Err(HeapError::BackingMismatch);
        }
        let mut slabs: [Option<Slab<'a>>; SizeClassTable::CLASS_COUNT as usize] =
            core::array::from_fn(|_| None);
        let mut rest_arena = arena;
        let mut rest_meta = meta;
        let mut class = 0;
        while class < SizeClassTable::CLASS_COUNT as usize {
            let object_size = SizeClassTable::object_size_for_class(class as u32)?;
            match carve_one(
                rest_arena,
                rest_meta,
                class_capacities[class],
                object_size,
                zero_on_alloc,
                poison_on_free,
            ) {
                Ok((slab, arena, meta)) => {
                    slabs[class] = slab;
                    rest_arena = arena;
                    rest_meta = meta;
                }
                Err(err) => return Err(err),
            }
            class += 1;
        }
        Ok(CacheFrontEnd { slabs })
    }

    /// Routes a request by size class and allocates one slot of that
    /// class's slab.
    ///
    /// The request is classified by [`SizeClassTable::class_index_for_size`]:
    /// zero requests fail ([`HeapError::ZeroSizedRequest`]); requests
    /// above the largest class fail ([`HeapError::RequestTooLarge`],
    /// the large-object route, ticket CEP-104); every other request
    /// maps to the minimal covering class whose slab allocates the
    /// slot. A class configured with zero capacity or a full slab fails
    /// closed with [`HeapError::Exhausted`] (the class-full condition; no
    /// growth path exists by design).
    // CEP:WHAT: Classifies a request, routes it to the minimal covering class, and allocates through that class's slab.
    // CEP:WHY: design.md 4.3 size-class routing: the front end is the single place that turns a request size into a class choice, so the minimal-covering rule cannot drift between callers, and class-full fails closed as the ticket requires.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the size-class rejections, Exhausted for a disabled or full class, and no partial state on any path (the slab's alloc is transactional).
    // CEP:ASSUMES: The request is an untrusted byte count; the class slabs were validated at construction.
    // CEP:COST: O(log request) classification plus the class slab's O(1) allocation.
    // CEP:EVIDENCE: unit test test_frontend_routing_matrix; Kani harness MEM-b37.
    // CEP:SECURITY: Zero-on-alloc of the class slab governs disclosure (design.md 1.3); no request can reach a slab whose object size does not cover it.
    // CEP:ID: MEM-a112
    pub fn alloc(&mut self, request: usize) -> Result<HeapTicket, HeapError> {
        let class = SizeClassTable::class_index_for_size(request)?;
        match self.slabs[class as usize].as_mut() {
            Some(slab) => match slab.alloc() {
                Ok(handle) => Ok(HeapTicket { class, handle }),
                Err(err) => Err(err),
            },
            None => Err(HeapError::Exhausted),
        }
    }

    /// Routes a ticket by its class and frees the slot named by its
    /// handle after the named slab's full validation.
    // CEP:WHAT: Validates the ticket's class and frees through the named class's slab.
    // CEP:WHY: design.md 4.5 obligations hold at the front end exactly as at the slab: the class check is the front end's own bounds validation, and the slab's three-stage handle validation discharges double free and use-after-free; a ticket naming a disabled class is refused because no such ticket was ever issued.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidClass for a class at or above the class count, SlotNotLive for a disabled class, and the slab's InvalidSlot, SlotNotLive, or StaleHandle otherwise; state is unchanged on every error path.
    // CEP:ASSUMES: The ticket is untrusted; the handle validates only within the named class's slab (per-class authority, the documented TM-3 residual in the crate header).
    // CEP:COST: O(1) class check plus the class slab's O(1) free.
    // CEP:EVIDENCE: unit test test_frontend_free_and_validation; Kani harness MEM-b37.
    // CEP:SECURITY: Free is the reclamation boundary; the class and handle are validated before any byte is touched.
    // CEP:ID: MEM-a113
    pub fn free(&mut self, ticket: HeapTicket) -> Result<(), HeapError> {
        let class = ticket.class();
        if class >= SizeClassTable::CLASS_COUNT {
            return Err(HeapError::InvalidClass);
        }
        match self.slabs[class as usize].as_mut() {
            Some(slab) => slab.free(ticket.handle()),
            None => Err(HeapError::SlotNotLive),
        }
    }

    /// Routes a ticket by its class and resolves the slot named by its
    /// handle to its exclusive byte range.
    // CEP:WHAT: Validates the ticket's class and resolves the handle through the named class's slab.
    // CEP:WHY: design.md 4.3 lifetime validation at the front end: object access revalidates the class and the full handle, and the borrow tie prevents aliasing between the slot view and front-end control state.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns the free path's taxonomy; no state mutation occurs on any path.
    // CEP:ASSUMES: The ticket is untrusted.
    // CEP:COST: O(1) class check plus the class slab's O(1) validation.
    // CEP:EVIDENCE: unit test test_frontend_free_and_validation.
    // CEP:SECURITY: Use-after-free discharge for the front-end access path (design.md 4.5).
    // CEP:ID: MEM-a114
    pub fn slot_mut(&mut self, ticket: HeapTicket) -> Result<&mut [u8], HeapError> {
        let class = ticket.class();
        if class >= SizeClassTable::CLASS_COUNT {
            return Err(HeapError::InvalidClass);
        }
        match self.slabs[class as usize].as_mut() {
            Some(slab) => slab.slot_mut(ticket.handle()),
            None => Err(HeapError::SlotNotLive),
        }
    }

    /// Read-only per-class control witness: the live count and free-list
    /// head of every class slab.
    // CEP:WHAT: Returns the (live, free head) pair of every class slab as one read-only witness.
    // CEP:WHY: Transactionality checks at the front end compare every class's control state before and after a refused operation; the witness keeps the check possible without exposing mutation (a disabled class reports (0, None) and never changes).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The witness is read-only.
    // CEP:COST: O(class count).
    // CEP:EVIDENCE: unit test test_frontend_free_and_validation (state-unchanged assertions).
    pub fn state_witness(&self) -> [(u64, Option<u32>); SizeClassTable::CLASS_COUNT as usize] {
        let mut witness = [(0u64, None); SizeClassTable::CLASS_COUNT as usize];
        let mut class = 0;
        while class < SizeClassTable::CLASS_COUNT as usize {
            if let Some(slab) = &self.slabs[class] {
                let (live, free_head, _) = slab.state();
                witness[class] = (live, free_head);
            }
            class += 1;
        }
        witness
    }
}

/// The carve result: the class's slab (None for a zero-capacity class) plus
/// the remaining arena and metadata slices.
// CEP:WHAT: The named carve result type of carve_one.
// CEP:WHY: Naming the triple keeps carve_one's signature readable (standards 62.4 explicit naming) while the borrows stay tied to the caller's lifetime.
// CEP:STATUS: complete
// CEP:FAILURE: none; a type alias.
// CEP:ASSUMES: none.
// CEP:COST: none; type-level only.
// CEP:EVIDENCE: cargo clippy -p civ-heap.
type Carved<'a> = (Option<Slab<'a>>, &'a mut [u8], &'a mut [SlotMeta]);

/// Carves one class's slab region off the front of the remaining arena
/// and metadata, returning the slab (None for a zero-capacity class)
/// and the remaining slices.
// CEP:WHAT: Splits the exact class region off the arena and metadata heads and constructs the class slab.
// CEP:WHY: The carve is the front end's only geometry mutation; one helper keeps the split-and-construct sequence (checked length, exact split, validated slab) defined once for all nine classes, and the returning of the remaining slices with the caller's lifetime is what allows the per-class borrows to live in the front-end struct.
// CEP:STATUS: complete
// CEP:FAILURE: Returns BackingMismatch when the remaining arena or metadata is shorter than the class region (unreachable after the exact-sum validation and retained defense) and propagates SlabConfig::new and Slab::new rejections.
// CEP:ASSUMES: The class region lengths were validated by the caller's exact-sum check.
// CEP:COST: O(capacity) for the slab free-list build.
// CEP:EVIDENCE: Kani harness MEM-b38.
// CEP:ID: MEM-a116
fn carve_one<'a>(
    arena: &'a mut [u8],
    meta: &'a mut [SlotMeta],
    capacity: u32,
    object_size: usize,
    zero_on_alloc: bool,
    poison_on_free: bool,
) -> Result<Carved<'a>, HeapError> {
    let required = match (object_size as u64).checked_mul(capacity as u64) {
        Some(required) => required,
        None => return Err(HeapError::Overflow),
    };
    let required = match usize::try_from(required) {
        Ok(required) => required,
        Err(_) => return Err(HeapError::Overflow),
    };
    if arena.len() < required {
        return Err(HeapError::BackingMismatch);
    }
    if meta.len() < capacity as usize {
        return Err(HeapError::BackingMismatch);
    }
    let (backing, arena_rest) = arena.split_at_mut(required);
    let (meta_head, meta_rest) = meta.split_at_mut(capacity as usize);
    if capacity == 0 {
        return Ok((None, arena_rest, meta_rest));
    }
    let config = crate::config::SlabConfig::new(
        object_size,
        capacity as usize,
        zero_on_alloc,
        poison_on_free,
    )?;
    let slab = Slab::new(&config, backing, meta_head)?;
    Ok((Some(slab), arena_rest, meta_rest))
}
