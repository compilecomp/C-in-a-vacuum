// CEP:FILE: source/kernel/civ-intr/src/vector.rs
// CEP:WHAT: The x86-64 interrupt-vector allocator over a caller-provided 256-bit bitmap backing: reserved-range policy (CPU exceptions below RESERVED_LOW plus the syscall vector), lowest-free allocation, specific-claim allocation, free with double-free and reserved-range refusal, and population accounting.
// CEP:WHY: design.md 3.6 requires interrupt vector allocation as the first component of the interrupt subsystem and design.md 1.2 requires MSI/MSI-X configuration to draw vectors from a shared space; a fixed 256-vector model with explicit reservation policy makes every claim and release nameable, bounded, and provable before any hardware port exists (ticket CEP-110 scope).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: Every operation returns a typed IntrError or Option instead of panicking; failed operations leave the bitmap bit-identical; no allocation, no I/O, no real IDT or APIC access.
// CEP:ASSUMES: The x86-64 architecture defines 256 vectors, 32 of which (0..32) are architecturally reserved for CPU exceptions and one of which (0x80 by default) is set aside for the configurable syscall entry; the caller owns the bitmap exclusively for the allocator's lifetime (enforced by the mutable borrow); vector arguments are untrusted u8 values, and u8 cannot exceed 255, so no vector argument can index outside the bitmap.
// CEP:COST: allocate O(VECTOR_WORDS) word probes (4 at the shipped constants) plus one trailing-zeros scan; allocate_specific, free, and is_taken O(1); allocated_count O(VECTOR_WORDS); all allocation-free.
// CEP:EVIDENCE: unit tests test_vector_allocation_lifecycle and test_vector_free_semantics in source/kernel/civ-intr/tests/intr_tests.rs; Kani harness proof_vector_alloc_unique in src/proofs.rs.
// CEP:SECURITY: The allocator is the sole authority for vector ownership (design.md 3.6); every untrusted vector argument fails closed with a typed error before any bit is touched.

//! The x86-64 interrupt-vector allocator (design.md 3.6).
//!
//! The vector space is the fixed x86-64 space of `X86_VECTORS` (256)
//! vectors, tracked as a 256-bit bitmap over a caller-provided
//! `[u64; VECTOR_WORDS]` backing store. Vectors below `RESERVED_LOW` (32)
//! are the architecturally reserved CPU-exception vectors and are never
//! allocatable; `SYSCALL_VECTOR` (0x80 by default) is additionally reserved
//! for the syscall entry. The syscall vector is a named constant: a port
//! that moves the syscall entry to a different vector changes this one
//! definition point, and the reservation policy follows it.
//!
//! # Hardware port boundary
//!
//! This model performs no IDT, local-APIC, I/O-APIC, or MSI/MSI-X table
//! programming; those registers are the scope of ticket CEP-110. The
//! allocator decides only which vector numbers are owned; the port binds
//! the numbers to hardware entries. MSI and MSI-X message vectors are
//! drawn from the same space (design.md 1.2): a device driver asks the
//! owning table for a line, and the line's vector is the number the port
//! programs into the device's MSI/MSI-X table.

use crate::error::IntrError;

/// The size of the x86-64 interrupt vector space.
pub const X86_VECTORS: u32 = 256;

/// The first allocatable vector; vectors below this are CPU exceptions.
pub const RESERVED_LOW: u8 = 32;

/// The vector reserved for the configurable syscall entry (0x80 by default).
pub const SYSCALL_VECTOR: u8 = 0x80;

/// The number of vectors the reservation policy withholds: the CPU-exception range plus the syscall vector.
pub const RESERVED_COUNT: u32 = RESERVED_LOW as u32 + SYSCALL_RESERVE;

/// The number of u64 words covering the vector bitmap.
pub const VECTOR_WORDS: usize = (X86_VECTORS / BITS_PER_WORD) as usize;

/// Bits per bitmap word.
const BITS_PER_WORD: u32 = 64;

/// BITS_PER_WORD in usize for the lowest-free computation.
const BITS_PER_WORD_USIZE: usize = 64;

/// Word-index shift for a u8 vector.
const WORD_SHIFT: u8 = 6;

/// Bit-index mask for a u8 vector.
const WORD_BIT_MASK: u8 = 63;

/// The syscall reservation occupies one vector.
const SYSCALL_RESERVE: u32 = 1;

/// Word index of the CPU-exception reservation (bits 0..RESERVED_LOW).
const WORD_INDEX_EXCEPTIONS: usize = 0;

/// Word index holding the syscall-vector bit.
const WORD_INDEX_SYSCALL: usize = (SYSCALL_VECTOR as u32 / BITS_PER_WORD) as usize;

/// Bit of `SYSCALL_VECTOR` within its word.
const SYSCALL_BIT: u64 = 1 << (SYSCALL_VECTOR % BITS_PER_WORD_U8);

/// BITS_PER_WORD as u8 for the bit-index computation.
const BITS_PER_WORD_U8: u8 = 64;

/// Mask covering the architecturally reserved low vectors in word zero.
const LOW_RESERVED_MASK: u64 = 0xFFFF_FFFF;

/// A bitmap word with every vector taken.
const WORD_FULL: u64 = u64::MAX;

/// A cleared bitmap word.
const WORD_EMPTY: u64 = 0;

/// The single set bit used for claim and release.
const BIT_ONE: u64 = 1;

/// The allocator over a caller-owned 256-bit vector bitmap.
///
/// One allocator owns one bitmap for its lifetime; the borrow checker
/// enforces single ownership through the `&mut` backing.
// CEP:WHAT: The vector allocator state: the bitmap borrow and the reservation policy applied at construction.
// CEP:WHY: design.md 3.6 vector allocation over a fixed space; the caller-provided bitmap keeps the model free of allocation and lets the kernel place the bitmap in any memory it owns.
// CEP:STATUS: complete
// CEP:FAILURE: none at construction; the fixed array length cannot be wrong and the reservation write is total.
// CEP:ASSUMES: The backing store is caller-owned kernel memory; its contents at hand-over are untrusted and fully overwritten here.
// CEP:COST: O(VECTOR_WORDS) clearing pass plus O(1) reservation writes at construction.
// CEP:EVIDENCE: unit tests test_vector_allocation_lifecycle and test_vector_free_semantics in tests/intr_tests.rs.
// CEP:SECURITY: The construction writes the reservation bits, so no untrusted backing content can surface as a free reserved vector.
#[derive(Debug)]
pub struct VectorAllocator<'a> {
    /// The 256-bit vector ownership bitmap.
    pub(crate) words: &'a mut [u64; VECTOR_WORDS],
}

impl<'a> VectorAllocator<'a> {
    /// Claims the lowest free vector, or `None` when the allocatable space is exhausted.
    ///
    /// Reserved vectors are never returned: the scan skips only words that
    /// are full, and the reservation bits keep reserved vectors set from
    /// construction onward.
    // CEP:ID: CS-a91
    // CEP:WHAT: Allocates the lowest free vector, sets its bit, and returns the vector number.
    // CEP:WHY: design.md 3.6 interrupt vector allocation; lowest-free-first is the deterministic policy that makes allocation reproducible and the uniqueness proof tractable, and it keeps vector density packed for cache locality in the eventual IDT (design.md 3.6 port, ticket CEP-110).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns None exactly when every bit in the bitmap is set; no partial state exists on that path and no bit is written.
    // CEP:ASSUMES: The reservation bits were set at construction and only this allocator's methods mutate the bitmap (single ownership by borrow).
    // CEP:COST: O(VECTOR_WORDS) word loads (4 at the shipped constants) plus one trailing-zeros scan on the first non-full word; one bit set on success; allocation-free.
    // CEP:EVIDENCE: unit test test_vector_allocation_lifecycle; Kani harness proof_vector_alloc_unique.
    // CEP:SECURITY: A successful claim proves the bit was clear, so no two live claims can hold the same vector (pinned by Kani over bounded sequences).
    pub fn allocate(&mut self) -> Option<u8> {
        let mut word_index = 0;
        while word_index < VECTOR_WORDS {
            let word = self.words[word_index];
            if word != WORD_FULL {
                let bit = (!word).trailing_zeros() as usize;
                let vector = word_index * BITS_PER_WORD_USIZE + bit;
                self.words[word_index] = word | (BIT_ONE << bit);
                return Some(vector as u8);
            }
            word_index += 1;
        }
        None
    }

    /// Claims one specific vector.
    ///
    /// Reserved vectors are refused with [`IntrError::VectorReserved`] and
    /// already-claimed vectors with [`IntrError::VectorInUse`]; both refusals
    /// leave the bitmap bit-identical.
    // CEP:ID: CS-a92
    // CEP:WHAT: Claims a caller-named vector after the reservation and in-use checks, or fails closed with a typed error and no state change.
    // CEP:WHY: design.md 3.6 interrupt routing and MSI/MSI-X configuration (design.md 1.2) need named-vector claims: a device driver or the syscall entry binds a specific vector, and the fail-closed refusal is the boundary that keeps the shared vector space consistent.
    // CEP:STATUS: complete
    // CEP:FAILURE: VectorReserved for every reserved vector, VectorInUse for every already-claimed vector; no bit is written on any error path.
    // CEP:ASSUMES: The vector argument is an untrusted u8; u8 cannot name a vector outside the 256-vector space.
    // CEP:COST: O(1); two checks and one bit set on success.
    // CEP:EVIDENCE: unit test test_vector_allocation_lifecycle; Kani harness proof_vector_alloc_unique.
    // CEP:SECURITY: Untrusted vector arguments are classified before any mutation, so no claim can bypass the reservation policy.
    pub fn allocate_specific(&mut self, vector: u8) -> Result<(), IntrError> {
        if VectorAllocator::is_reserved(vector) {
            return Err(IntrError::VectorReserved);
        }
        if self.is_taken(vector) {
            return Err(IntrError::VectorInUse);
        }
        let index = (vector >> WORD_SHIFT) as usize;
        let bit = vector & WORD_BIT_MASK;
        self.words[index] |= BIT_ONE << bit;
        Ok(())
    }

    /// Releases one vector back to the allocatable space.
    ///
    /// Reserved-range releases and double frees are refused with typed
    /// errors and leave the bitmap bit-identical.
    // CEP:ID: CS-a93
    // CEP:WHAT: Frees a claimed vector, or fails closed on reserved-range release and double free with no state change.
    // CEP:WHY: design.md 3.6 vector allocation is two-directional: lines are destroyed and MSI/MSI-X tables are reprogrammed, so vector release must be exact; a double free would silently allow two future owners of one vector, and a reserved-range release would corrupt the exception-delivery policy.
    // CEP:STATUS: complete
    // CEP:FAILURE: VectorReserved for every reserved vector, VectorNotAllocated for every currently free vector; no bit is written on any error path.
    // CEP:ASSUMES: The vector argument is an untrusted u8; u8 cannot name a vector outside the 256-vector space.
    // CEP:COST: O(1); two checks and one bit clear on success.
    // CEP:EVIDENCE: unit test test_vector_free_semantics; Kani harness proof_vector_alloc_unique.
    // CEP:SECURITY: The double-free refusal is the vector-space analog of the no-double-free obligation (design.md 4.5); the reserved refusal protects the exception vectors.
    pub fn free(&mut self, vector: u8) -> Result<(), IntrError> {
        if VectorAllocator::is_reserved(vector) {
            return Err(IntrError::VectorReserved);
        }
        if !self.is_taken(vector) {
            return Err(IntrError::VectorNotAllocated);
        }
        let index = (vector >> WORD_SHIFT) as usize;
        let bit = vector & WORD_BIT_MASK;
        self.words[index] &= !(BIT_ONE << bit);
        Ok(())
    }

    /// True when the vector's bit is set: the vector is claimed or reserved.
    // CEP:WHAT: Reports the raw bit state of one vector (claimed or reserved).
    // CEP:WHY: The register path and the proofs need a probe of the ownership bit; the doc pins that reserved vectors read true so callers never mistake a reserved vector for free.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every u8 vector.
    // CEP:ASSUMES: The vector argument is an untrusted u8; the index math is total because u8 is below the vector-space size.
    // CEP:COST: O(1); one word load, one shift, one mask.
    // CEP:EVIDENCE: unit tests test_vector_allocation_lifecycle and test_vector_free_semantics.
    // CEP:SECURITY: Leaks one bit of ownership state only, which the line table is entitled to.
    pub fn is_taken(&self, vector: u8) -> bool {
        let index = (vector >> WORD_SHIFT) as usize;
        let bit = vector & WORD_BIT_MASK;
        ((self.words[index] >> bit) & BIT_ONE) != WORD_EMPTY
    }

    /// The number of set bits: reserved plus claimed vectors.
    // CEP:WHAT: Counts the set bits of the bitmap.
    // CEP:WHY: The uniqueness invariant ties this count to the claim/free history; the tests and the Kani harness use it as the population witness.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total. The sum of four u32 popcounts is at most 256, far below u32::MAX.
    // CEP:ASSUMES: The bitmap length is exactly VECTOR_WORDS (fixed by the type).
    // CEP:COST: O(VECTOR_WORDS) popcounts.
    // CEP:EVIDENCE: unit tests test_vector_allocation_lifecycle and test_vector_free_semantics; Kani harness proof_vector_alloc_unique.
    // CEP:SECURITY: Leaks the population count only.
    pub fn allocated_count(&self) -> u32 {
        let mut count = 0;
        for word in self.words.iter() {
            count += word.count_ones();
        }
        count
    }

    /// Validates the backing store, clears it, and stamps the reservation policy.
    // CEP:WHAT: Constructs the allocator over a caller-provided bitmap, clearing every word and setting the CPU-exception and syscall reservation bits.
    // CEP:WHY: All reservation policy is applied once at construction so every later operation works over a proven-valid bitmap; untrusted backing contents can never surface as a free reserved vector.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; the fixed array length cannot be wrong and both writes are total.
    // CEP:ASSUMES: The caller owns the bitmap exclusively for the allocator's lifetime, enforced by the mutable borrow.
    // CEP:COST: O(VECTOR_WORDS) clearing pass plus O(1) reservation writes.
    // CEP:EVIDENCE: unit tests test_vector_allocation_lifecycle and test_vector_free_semantics in tests/intr_tests.rs.
    // CEP:SECURITY: The fused clear-and-reserve pass is the deterministic fresh state over caller memory.
    pub fn new(backing: &'a mut [u64; VECTOR_WORDS]) -> Self {
        for word in backing.iter_mut() {
            *word = WORD_EMPTY;
        }
        backing[WORD_INDEX_EXCEPTIONS] = LOW_RESERVED_MASK;
        backing[WORD_INDEX_SYSCALL] |= SYSCALL_BIT;
        Self { words: backing }
    }

    /// The reservation policy: CPU-exception vectors and the syscall vector.
    // CEP:WHAT: Decides whether a vector is withheld by policy.
    // CEP:WHY: One definition point for the reservation predicate keeps the range checks in allocate_specific, free, and the proofs identical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over every u8 vector.
    // CEP:ASSUMES: RESERVED_LOW and SYSCALL_VECTOR are within the u8 vector space.
    // CEP:COST: O(1); two comparisons.
    // CEP:EVIDENCE: unit test test_vector_allocation_lifecycle; Kani harness proof_vector_alloc_unique.
    // CEP:SECURITY: The predicate is the reservation authority; no claim or release path may bypass it.
    pub const fn is_reserved(vector: u8) -> bool {
        vector < RESERVED_LOW || vector == SYSCALL_VECTOR
    }
}
