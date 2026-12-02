// CEP:FILE: source/kernel/civ-fs/src/proofs_dir.rs
// CEP:WHAT: Kani bounded model-checking harness proof_dir_lookup_insert_exact: over a two-entry one-block directory holding one active entry, a symbolic padded name (one to sixteen nonzero bytes, zeros only as the pad suffix) is inserted and the insert succeeds exactly when no active entry already holds the name (a duplicate is a typed transactional rejection), lookup resolves exactly the inserted names and nothing else, removal deactivates the entry (the name stops resolving) and the freed slot is reused by a later insert, and a third insert into the full block is a typed transactional DirFull rejection.
// CEP:WHY: design.md 6.3 directory format makes insert, lookup, and removal semantics exact and design.md 6.4 malformed-filesystem handling makes every name untrusted (threat models TM-1, TM-2), so the uniqueness, capacity, and reuse contracts must be mechanical (standards 54.1 FV prime law), discharged against the shipped directory codec over bounded symbolic names, not against a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: a 64-byte directory block of two entry slots over a proof geometry (inode count 4), one concrete active entry, one symbolic name field with a symbolic length in one-to-sixteen, nonzero bytes below the length, assumed distinct from the concrete capacity-arm name gamma (the DirFull arm models a fresh third name; the duplicate arm is exercised through alpha), and two concrete third names for the capacity and reuse arms.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-fs --harness proof_dir_lookup_insert_exact; log at the central run (verification/evidence/kani/); status per fragments/proofs.json.
// CEP:SECURITY: The harness models the TM-2 malicious caller through the symbolic name shape and the TM-1 malicious device through the block bytes the shipped codec produces and re-reads.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (central run at integration; logs in verification/evidence/kani/)
// CEP:FV-SCRIPT: cargo kani -p civ-fs --harness proof_dir_lookup_insert_exact
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped insert, lookup, and removal paths (no abstract model). Bounded: a two-slot block, one concrete active entry, one symbolic padded name with valid shape, and two concrete follow-up names; malformed names (empty, over-long, interior zeros) and multi-block directories are outside the model and covered by the forged-directory matrix in tests/fs_tests.rs; unbounded universality is not claimed.
// CEP:FV-AXIOMS: none
//! Kani harness: directory insert/lookup/removal exactness.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::dir::{self, DIR_ENTRY_FLAGS_OFF, DIR_ENTRY_SIZE, DIR_FLAG_ACTIVE, DIR_NAME_LEN};
use crate::error::FsError;
use crate::superblock::{geometry_from_parts, JOURNAL_FIXED_START};

/// Block size of the proof geometry in bytes (two entry slots).
pub(crate) const PROOF_DIR_BLOCK_SIZE: u16 = 64;
/// Journal length in blocks of the proof geometry.
pub(crate) const PROOF_DIR_JOURNAL_BLOCKS: u32 = 4;
/// Inode count of the proof geometry.
pub(crate) const PROOF_DIR_INODES: u32 = 4;
/// Block count of the proof geometry.
pub(crate) const PROOF_DIR_BLOCK_COUNT: u32 = 16;
/// Block bytes of the proof geometry.
pub(crate) const PROOF_DIR_BLOCK_BYTES: usize = PROOF_DIR_BLOCK_SIZE as usize;
/// The concrete first entry name.
pub(crate) const PROOF_DIR_NAME_ALPHA: &[u8] = b"alpha";
/// The concrete third name for the capacity arm.
pub(crate) const PROOF_DIR_NAME_GAMMA: &[u8] = b"gamma";
/// Inode index of the concrete first entry.
pub(crate) const PROOF_DIR_INODE_ALPHA: u32 = 1;
/// Inode index the symbolic insert carries.
pub(crate) const PROOF_DIR_INODE_BETA: u32 = 2;
/// Inode index of the concrete third entry.
pub(crate) const PROOF_DIR_INODE_GAMMA: u32 = 3;
/// The compare grain of the block-equality witness (bytes per word).
pub(crate) const DIR_PROOF_WORD: usize = 4;

// CEP:ID: CS-e30
// CEP:WHAT: Proves insert succeeds exactly when the name is unique among active entries and a slot is free (typed transactional NameDuplicate and DirFull rejections otherwise), lookup resolves exactly the active entries, and removal deactivates the entry and frees the slot for reuse.
// CEP:WHY: Discharges the directory-format semantics of design.md 6.3 and the malformed-name handling of design.md 6.4 over bounded symbolic names (threat models TM-1, TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition fails the harness itself.
// CEP:ASSUMES: Declared model bound: a two-slot 64-byte block over the proof geometry, one concrete active entry, one symbolic padded name (length one to sixteen, nonzero below the length, zeros as the pad suffix, distinct from the concrete capacity-arm name gamma), and the two concrete names alpha and gamma.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-fs --harness proof_dir_lookup_insert_exact; registered as fragments/proofs.json entry CS-e30.
// CEP:SECURITY: Models the malicious caller (TM-2) through the symbolic name field and the untrusted block bytes (TM-1) through the shipped codec round-trip.
#[kani::proof]
#[kani::unwind(32)]
fn proof_dir_lookup_insert_exact() {
    let geometry = geometry_from_parts(
        PROOF_DIR_BLOCK_SIZE,
        PROOF_DIR_BLOCK_COUNT,
        PROOF_DIR_INODES,
        JOURNAL_FIXED_START,
        PROOF_DIR_JOURNAL_BLOCKS,
    )
    .unwrap();
    let mut block = [0; PROOF_DIR_BLOCK_BYTES];
    dir::insert(
        &mut block,
        &geometry,
        PROOF_DIR_NAME_ALPHA,
        PROOF_DIR_INODE_ALPHA,
    )
    .unwrap();
    assert_eq!(
        dir::lookup(&block, &geometry, PROOF_DIR_NAME_ALPHA).unwrap(),
        Some(PROOF_DIR_INODE_ALPHA),
        "lookup missed the freshly inserted entry"
    );
    let name_len: u8 = kani::any();
    kani::assume(name_len >= 1 && name_len <= DIR_NAME_LEN as u8);
    let name_field: [u8; DIR_NAME_LEN] = kani::any();
    for index in 0..DIR_NAME_LEN {
        if (index as u8) < name_len {
            kani::assume(name_field[index] != 0);
        } else {
            kani::assume(name_field[index] == 0);
        }
    }
    let name = &name_field[..name_len as usize];
    let gamma_field = dir::pad_name(PROOF_DIR_NAME_GAMMA).unwrap();
    kani::assume(name_field != gamma_field);
    let conflict = active_holds_name(&block, &name_field);
    let frozen = block;
    let outcome = dir::insert(&mut block, &geometry, name, PROOF_DIR_INODE_BETA);
    assert!(
        outcome.is_ok() != conflict,
        "insert must succeed exactly when the name is unique and space remains"
    );
    if conflict {
        assert_eq!(
            outcome.unwrap_err(),
            FsError::NameDuplicate,
            "the duplicate name was not typed"
        );
        assert!(
            block_words_equal(&block, &frozen),
            "the rejected duplicate insert mutated the directory block"
        );
        assert_eq!(
            dir::lookup(&block, &geometry, name).unwrap(),
            Some(PROOF_DIR_INODE_ALPHA),
            "lookup is not exact for the duplicated name"
        );
        let removed = dir::remove(&mut block, &geometry, PROOF_DIR_NAME_ALPHA).unwrap();
        assert_eq!(
            removed, PROOF_DIR_INODE_ALPHA,
            "removal returned the wrong inode"
        );
        assert_eq!(
            dir::lookup(&block, &geometry, PROOF_DIR_NAME_ALPHA).unwrap(),
            None,
            "the removed name still resolves"
        );
        dir::insert(&mut block, &geometry, name, PROOF_DIR_INODE_BETA).unwrap();
        assert_eq!(
            dir::lookup(&block, &geometry, name).unwrap(),
            Some(PROOF_DIR_INODE_BETA),
            "the freed slot was not reused for the previously duplicate name"
        );
    } else {
        outcome.unwrap();
        let after_insert = block;
        assert_eq!(
            dir::lookup(&block, &geometry, name).unwrap(),
            Some(PROOF_DIR_INODE_BETA),
            "lookup is not exact for the inserted symbolic name"
        );
        assert_eq!(
            dir::lookup(&block, &geometry, PROOF_DIR_NAME_ALPHA).unwrap(),
            Some(PROOF_DIR_INODE_ALPHA),
            "lookup lost the earlier entry after an insert"
        );
        let full = dir::insert(
            &mut block,
            &geometry,
            PROOF_DIR_NAME_GAMMA,
            PROOF_DIR_INODE_GAMMA,
        );
        assert_eq!(
            full.unwrap_err(),
            FsError::DirFull,
            "the full directory accepted a third entry"
        );
        assert!(
            block_words_equal(&block, &after_insert),
            "the DirFull rejection mutated the directory block"
        );
        let removed = dir::remove(&mut block, &geometry, PROOF_DIR_NAME_ALPHA).unwrap();
        assert_eq!(
            removed, PROOF_DIR_INODE_ALPHA,
            "removal returned the wrong inode"
        );
        assert_eq!(
            dir::lookup(&block, &geometry, PROOF_DIR_NAME_ALPHA).unwrap(),
            None,
            "the removed name still resolves"
        );
        dir::insert(
            &mut block,
            &geometry,
            PROOF_DIR_NAME_GAMMA,
            PROOF_DIR_INODE_GAMMA,
        )
        .unwrap();
        assert_eq!(
            dir::lookup(&block, &geometry, PROOF_DIR_NAME_GAMMA).unwrap(),
            Some(PROOF_DIR_INODE_GAMMA),
            "the deactivated slot was not reused by the later insert"
        );
    }
    dir::parse_block(&block, &geometry).unwrap();
}

// CEP:WHAT: Reports whether two proof blocks are byte-identical, compared in four-byte words so every loop stays inside the declared unwind bound.
// CEP:WHY: The transactional-rejection asserts compare whole 64-byte blocks; the array-equality lowering is a memcmp whose single loop runs the full block length past the harness unwind, so the witness compares in words (sixteen outer iterations, four inner) with identical semantics.
// CEP:STATUS: complete
// CEP:FAILURE: none over the proof block (both slices cover the block span).
// CEP:ASSUMES: Both slices hold at least PROOF_DIR_BLOCK_BYTES bytes.
// CEP:COST: O(block bytes) word-grain compare.
// CEP:EVIDENCE: the transactional-rejection asserts of the harness proof_dir_lookup_insert_exact.
// CEP:SECURITY: reads proof-owned bytes only.
fn block_words_equal(left: &[u8], right: &[u8]) -> bool {
    for word in 0..(PROOF_DIR_BLOCK_BYTES / DIR_PROOF_WORD) {
        let base = word * DIR_PROOF_WORD;
        let mut equal = true;
        for offset in 0..DIR_PROOF_WORD {
            if left[base + offset] != right[base + offset] {
                equal = false;
            }
        }
        if !equal {
            return false;
        }
    }
    true
}

// CEP:WHAT: Reports whether any active entry of the block holds the given padded name field.
// CEP:WHY: The insert iff-condition needs an independent reference for active-name uniqueness (the reference the shipped insert's duplicate scan must agree with).
// CEP:STATUS: complete
// CEP:FAILURE: none over the proof block (every probe is inside the entry span).
// CEP:ASSUMES: The block covers the entry span of the proof geometry.
// CEP:COST: O(slots times name length) field compare.
// CEP:EVIDENCE: the insert iff-condition of the harness proof_dir_lookup_insert_exact.
// CEP:SECURITY: reads proof-owned bytes only.
fn active_holds_name(block: &[u8], field: &[u8; DIR_NAME_LEN]) -> bool {
    let capacity = dir::entries_per_block(PROOF_DIR_BLOCK_SIZE);
    for slot in 0..capacity {
        if block[slot * DIR_ENTRY_SIZE + DIR_ENTRY_FLAGS_OFF] == DIR_FLAG_ACTIVE {
            let mut equal = true;
            for offset in 0..DIR_NAME_LEN {
                if block[slot * DIR_ENTRY_SIZE + offset] != field[offset] {
                    equal = false;
                }
            }
            if equal {
                return true;
            }
        }
    }
    false
}
