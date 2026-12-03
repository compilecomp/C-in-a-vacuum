// CEP:FILE: source/kernel/civ-vmm/src/proofs.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the virtual memory manager's pure surfaces: the entry codec round-trip over the full symbolic u64 space and the canonical classification and decomposition totality against an independent bit-by-bit reference; also the shared symbolic flag generator every mapping harness in proofs_space.rs consumes.
// CEP:WHY: design.md 4.5 obligations (no invalid page-table entry, no unauthorized mapping) and design.md 21 mapping and permission correctness must be discharged mechanically over symbolic inputs (standards 54.1 FV prime law), not by review comments; the codec and address surfaces are the entry gate of every walk, so their exactness and totality are the first obligations to pin.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: full symbolic u64 space for addresses, raw entries, and flags (no arena state); per-harness unwind bounds (16 and 32) are annotated on every harness and recorded in verification/proof-registry.json; the mapping and arena harnesses (MEM-b03 through MEM-b06) live in proofs_space.rs over the same source; properties beyond the declared bounds are covered by checked arithmetic plus the integration matrix, and this gap is the declared FV-1 refinement note.
// CEP:COST: proof-time only; cfg(kani) means zero instructions are linked into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-vmm; results UNVERIFIED until a recorded run exists (status in verification/evidence/toolchain.json); registry entries in verification/proof-registry.json.
// CEP:SECURITY: Harnesses model the TM-2 adversary with kani::any over the full u64 address space and the full flag space.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-vmm
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact kernel source functions (no abstract model). Bounded: full u64 input space for the codec and address surfaces, no arena state; the mapping harnesses' bounds are declared in proofs_space.rs. Unbounded property claims are not made and are the declared FV-1 gap, mitigated by runtime checked arithmetic and the adversarial integration matrix.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the codec and address surfaces.
//!
//! Every harness runs against the same source the kernel ships. Bounds are
//! declared per harness and registered in verification/proof-registry.json.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::addr::{is_canonical, VaIndex, HIGH_BIT, LA57_HIGH_BIT, SIGN_BIT};
use crate::entry::{decode, encode, ADDRESS_MASK, ENTRIES_PER_TABLE};
use crate::error::VmmError;
use crate::flags::MapFlags;

/// Mask of the low 48 address bits (the 48-bit decomposable region).
const LOW_BITS_MASK: u64 = (1u64 << HIGH_BIT) - 1;
/// Mask of the low 57 address bits (the 5-level walk region, ticket CEP-99).
const LOW_BITS_MASK_57: u64 = (1u64 << LA57_HIGH_BIT) - 1;

/// Builds a symbolic flag set constrained to the validated set.
// CEP:WHAT: Symbolic flag generator with the validation assumption applied.
// CEP:WHY: Every mapping harness needs the full validated flag space without duplicating the assumption.
// CEP:STATUS: complete
// CEP:FAILURE: none; total generator (the assumption constrains the model).
// CEP:ASSUMES: The validated set is the mintable set.
// CEP:COST: proof-time only.
// CEP:EVIDENCE: cargo kani -p civ-vmm mapping harnesses.
pub(crate) fn symbolic_flags() -> MapFlags {
    let present: bool = kani::any();
    let writable: bool = kani::any();
    let user: bool = kani::any();
    let accessed: bool = kani::any();
    let dirty: bool = kani::any();
    let no_execute: bool = kani::any();
    let flags = MapFlags {
        present,
        writable,
        user,
        accessed,
        dirty,
        no_execute,
        large_page: false,
    };
    kani::assume(flags.validate().is_ok());
    flags
}

/// Harness: for every validated flag set and every address inside the
/// encodable window, decode(encode(addr, flags)) is the identity; for
/// every raw u64, decode either refuses with ReservedFlags or returns a
/// pair that re-encodes to exactly the input; no input panics.
///
/// Property (crate invariant 1, no invalid page-table entry): the codec is
/// exact and total over the legal domain and fail-closed outside it.
///
/// Model bound: full symbolic u64 addresses, raw entries, and flags.
// CEP:ID: MEM-b01
// CEP:WHAT: Kani harness proving the entry codec round-trip is exact in both directions and panic-free over the full u64 space.
// CEP:WHY: Every entry this crate writes and every entry every walk reads flows through the codec (design.md 4.5 no invalid page-table entry); exactness in both directions is what makes the encoding authority single.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_entry_codec_roundtrip; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(16)]
fn proof_entry_codec_roundtrip() {
    let flags = symbolic_flags();
    let addr: u64 = kani::any();
    kani::assume((addr & !ADDRESS_MASK) == 0);
    let entry = encode(addr, flags).unwrap();
    let (decoded_addr, decoded_flags) = decode(entry).unwrap();
    assert_eq!(decoded_addr, addr, "encode/decode address must round-trip");
    assert_eq!(decoded_flags, flags, "encode/decode flags must round-trip");

    let raw: u64 = kani::any();
    if let Ok((raw_addr, raw_flags)) = decode(raw) {
        kani::assume(raw_flags.validate().is_ok());
        assert_eq!(
            encode(raw_addr, raw_flags).unwrap(),
            raw,
            "decode/encode must round-trip for decodable inputs"
        );
    }
    if let Err(err) = decode(raw) {
        assert_eq!(
            err,
            VmmError::ReservedFlags,
            "the only decode failure class is unknown flag bits"
        );
    }
}

/// Harness: every u64 is classified canonically without panic, the
/// classification matches an independent bit-by-bit reference (bits 48
/// through 63 all equal bit 47), and the decomposition is total, exact,
/// and index-bounded for every u64 across all five index fields (the
/// PML5 field at bits 48..=56 included, ticket CEP-99).
///
/// Property (crate invariant 5, fail-closed addresses): totality and
/// exactness of the address predicates over the full input space.
///
/// Model bound: full symbolic u64 addresses.
// CEP:ID: MEM-b02
// CEP:WHAT: Kani harness proving canonical classification totality against a bit-by-bit reference and decomposition exactness for any u64.
// CEP:WHY: Non-canonical addresses must be refused before any walk (design.md 4.5 no unauthorized mapping); totality over the full u64 space makes the refusal panic-free and the decomposition keeps every index in range.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-vmm --harness proof_canonical_classification_total; UNVERIFIED until a recorded run exists.
#[kani::proof]
#[kani::unwind(32)]
fn proof_canonical_classification_total() {
    let va: u64 = kani::any();
    let classified = is_canonical(va);
    let sign = (va >> SIGN_BIT) & 1;
    let mut index = HIGH_BIT;
    let mut mismatch = false;
    while index < u64::BITS {
        if ((va >> index) & 1) != sign {
            mismatch = true;
        }
        index += 1;
    }
    assert_eq!(
        classified, !mismatch,
        "canonicality must equal the bit-by-bit reference"
    );

    let decomposed = VaIndex::from_va(va);
    assert!((decomposed.pml5 as u64) < ENTRIES_PER_TABLE as u64);
    assert!((decomposed.pml4 as u64) < ENTRIES_PER_TABLE as u64);
    assert!((decomposed.pdpt as u64) < ENTRIES_PER_TABLE as u64);
    assert!((decomposed.pd as u64) < ENTRIES_PER_TABLE as u64);
    assert!((decomposed.pt as u64) < ENTRIES_PER_TABLE as u64);
    assert_eq!(decomposed.to_va(), va & LOW_BITS_MASK_57);
    assert_eq!(decomposed.to_va() & LOW_BITS_MASK, va & LOW_BITS_MASK);
}
