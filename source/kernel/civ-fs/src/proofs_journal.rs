// CEP:FILE: source/kernel/civ-fs/src/proofs_journal.rs
// CEP:WHAT: Kani bounded model-checking harness proof_journal_replay_crash_consistent: a one-transaction journal whose COMMIT marker is written only on the non-crash arm of one symbolic crash bit, asserting that recovery replays exactly the committed prefix (both payload writes, exact report accounting), discards the partial trailing transaction with a data area byte-identical to the pre-recovery image, repairs the region to the empty journal, and is idempotent (a second recovery applies nothing and changes no byte).
// CEP:WHY: design.md 6.3 journaling, transaction semantics, metadata ordering, and crash recovery make the COMMIT marker the exact crash point of every mutation, and design.md 6.4 crash consistency with threat model TM-1 make that claim a mechanical obligation (standards 54.1 FV prime law), discharged against the shipped recovery path over bounded symbolic payloads, not against a review comment.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: a 640-byte backing (block size 64, five journal blocks, four record slots), a superblock written by the shipped encode, one transaction of BEGIN plus two WRITE records with fully symbolic 64-byte payloads against two data-region targets, and one symbolic crash bit selecting whether the COMMIT record is appended; the journal sequence is the first sequence of a fresh generation.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-fs --harness proof_journal_replay_crash_consistent; log at the central run (verification/evidence/kani/); status per fragments/proofs.json.
// CEP:SECURITY: The harness models the TM-1 malicious storage device through fully symbolic payload bytes and the crash-consistency adversary through the symbolic COMMIT-bit crash point.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (central run at integration; logs in verification/evidence/kani/)
// CEP:FV-SCRIPT: cargo kani -p civ-fs --harness proof_journal_replay_crash_consistent
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped append and recovery paths (no abstract model). Bounded: one transaction with two writes over a four-record region with symbolic payloads and a symbolic crash bit; the crash point modeled is the COMMIT marker of the single transaction, so a committed prefix that precedes a partial trailing transaction, journal wraparound, torn (checksum-invalid) mid-log records, and forged self-consistent records are outside the model and covered by the adversarial unit matrix in tests/fs_tests.rs; unbounded universality is not claimed.
// CEP:FV-AXIOMS: none
//! Kani harness: journal replay crash consistency and idempotence.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::journal::{self, JOURNAL_FIRST_SEQ};
use crate::superblock::{encode, geometry_from_parts, JOURNAL_FIXED_START};

/// Block size of the proof geometry in bytes.
pub(crate) const PROOF_JOURNAL_BLOCK_SIZE: u16 = 64;
/// Journal length in blocks of the proof geometry (four record slots).
pub(crate) const PROOF_JOURNAL_BLOCKS: u32 = 5;
/// Inode count of the proof geometry (one table block).
pub(crate) const PROOF_JOURNAL_INODES: u32 = 1;
/// Block count of the proof geometry (two data blocks).
pub(crate) const PROOF_JOURNAL_BLOCK_COUNT: u32 = 10;
/// Backing bytes of the proof geometry (block count times block size).
pub(crate) const PROOF_JOURNAL_BACKING: usize =
    PROOF_JOURNAL_BLOCK_COUNT as usize * PROOF_JOURNAL_BLOCK_SIZE as usize;
/// Block bytes of the proof geometry.
pub(crate) const PROOF_BLOCK_BYTES: usize = PROOF_JOURNAL_BLOCK_SIZE as usize;
/// First WRITE target (a data-region block).
pub(crate) const PROOF_TXN_TARGET_ONE: u32 = 9;
/// Second WRITE target (a data-region block).
pub(crate) const PROOF_TXN_TARGET_TWO: u32 = 8;
/// Sequence of the single modeled transaction.
pub(crate) const PROOF_JOURNAL_SEQ: u32 = 1;
/// Sequence the recovery report must hand to the next generation.
pub(crate) const PROOF_JOURNAL_NEXT_SEQ: u32 = 2;

// CEP:ID: CS-e27
// CEP:WHAT: Proves recovery replays exactly the committed prefix of the journal (iff the COMMIT marker exists), discards the partial trailing transaction with an unchanged data area, repairs the region to empty, and is idempotent over a bounded symbolic crash point and payload space.
// CEP:WHY: Discharges the crash-consistency contract of design.md 6.3 (transaction semantics, metadata ordering, crash recovery) and design.md 6.4 over bounded symbolic device bytes (threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition fails the harness itself.
// CEP:ASSUMES: Declared model bound: a 640-byte backing with a four-record journal region, one BEGIN plus two WRITE records with fully symbolic 64-byte payloads against the two data-region targets, and one symbolic crash bit that withholds the COMMIT record on the crash arm.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-fs --harness proof_journal_replay_crash_consistent; registered as fragments/proofs.json entry CS-e27.
// CEP:SECURITY: Models the malicious storage device (TM-1) through symbolic payloads and the crash adversary through the symbolic COMMIT-bit crash point.
#[kani::proof]
#[kani::unwind(352)]
fn proof_journal_replay_crash_consistent() {
    let crash: bool = kani::any();
    let mut backing = [0; PROOF_JOURNAL_BACKING];
    let geometry = geometry_from_parts(
        PROOF_JOURNAL_BLOCK_SIZE,
        PROOF_JOURNAL_BLOCK_COUNT,
        PROOF_JOURNAL_INODES,
        JOURNAL_FIXED_START,
        PROOF_JOURNAL_BLOCKS,
    )
    .unwrap();
    encode(&geometry, &mut backing).unwrap();
    let layout = journal::layout_for(&geometry);
    let (offset, length) = journal::region_bounds(&geometry);
    let payload_one: [u8; PROOF_BLOCK_BYTES] = kani::any();
    let payload_two: [u8; PROOF_BLOCK_BYTES] = kani::any();
    {
        let region = backing.get_mut(offset..offset + length).unwrap();
        let mut cursor = journal::fresh_cursor(JOURNAL_FIRST_SEQ);
        journal::append_begin(region, &layout, &mut cursor, PROOF_JOURNAL_SEQ).unwrap();
        journal::append_write(
            region,
            &layout,
            &mut cursor,
            PROOF_JOURNAL_SEQ,
            PROOF_TXN_TARGET_ONE,
            &payload_one,
        )
        .unwrap();
        journal::append_write(
            region,
            &layout,
            &mut cursor,
            PROOF_JOURNAL_SEQ,
            PROOF_TXN_TARGET_TWO,
            &payload_two,
        )
        .unwrap();
        if !crash {
            journal::append_commit(region, &layout, &mut cursor, PROOF_JOURNAL_SEQ).unwrap();
        }
    }
    let before_one = copy_block(&backing, PROOF_TXN_TARGET_ONE);
    let before_two = copy_block(&backing, PROOF_TXN_TARGET_TWO);
    let report = journal::recover(&mut backing, &geometry).unwrap();
    if crash {
        assert_eq!(
            report.committed_txns, 0,
            "recovery replayed a transaction without a COMMIT marker"
        );
        assert_eq!(
            report.applied_writes, 0,
            "recovery applied writes of a partial trailing transaction"
        );
        assert_eq!(
            copy_block(&backing, PROOF_TXN_TARGET_ONE),
            before_one,
            "discarding the partial transaction mutated the data area"
        );
        assert_eq!(
            copy_block(&backing, PROOF_TXN_TARGET_TWO),
            before_two,
            "discarding the partial transaction mutated the data area"
        );
    } else {
        assert_eq!(
            report.committed_txns, 1,
            "recovery did not replay the committed transaction"
        );
        assert_eq!(
            report.applied_writes, 2,
            "recovery did not apply exactly the two committed writes"
        );
        assert_eq!(
            copy_block(&backing, PROOF_TXN_TARGET_ONE),
            payload_one,
            "replay wrote content other than the journalled payload"
        );
        assert_eq!(
            copy_block(&backing, PROOF_TXN_TARGET_TWO),
            payload_two,
            "replay wrote content other than the journalled payload"
        );
    }
    assert_eq!(
        report.next_seq, PROOF_JOURNAL_NEXT_SEQ,
        "the next sequence must exceed the journalled BEGIN sequence"
    );
    assert_region_zero(&backing, &geometry);
    let frozen = backing;
    let second = journal::recover(&mut backing, &geometry).unwrap();
    assert_eq!(
        second.committed_txns, 0,
        "a second recovery replayed an already-repaired journal"
    );
    assert_eq!(
        second.applied_writes, 0,
        "a second recovery applied writes of an empty journal"
    );
    assert_eq!(
        second.next_seq, PROOF_JOURNAL_NEXT_SEQ,
        "a second recovery moved the sequence floor"
    );
    assert_eq!(backing, frozen, "recovery is not idempotent");
}

// CEP:WHAT: Copies one whole block of the backing into an owned value for equality witnesses.
// CEP:WHY: The replay and discard properties compare whole block images before and after recovery; an owned copy is the witness the asserts compare.
// CEP:STATUS: complete
// CEP:FAILURE: none over the proof geometry (the target block is inside the backing).
// CEP:ASSUMES: The block index is below the proof block count.
// CEP:COST: O(block size) copy.
// CEP:EVIDENCE: the equality witnesses of the harness proof_journal_replay_crash_consistent.
// CEP:SECURITY: reads proof-owned bytes only.
fn copy_block(backing: &[u8], block: u32) -> [u8; PROOF_BLOCK_BYTES] {
    let start = block as usize * PROOF_BLOCK_BYTES;
    let span = backing.get(start..start + PROOF_BLOCK_BYTES).unwrap();
    span.try_into().unwrap()
}

// CEP:WHAT: Asserts the whole journal region of the backing is zero (repaired to the empty journal).
// CEP:WHY: The repair half of the recovery contract (design.md 6.3 crash recovery): after recovery the region must hold the empty journal whatever was replayed or discarded.
// CEP:STATUS: complete
// CEP:FAILURE: A nonzero region byte fails the harness assertion.
// CEP:ASSUMES: The geometry is the proof geometry.
// CEP:COST: O(region length) scan.
// CEP:EVIDENCE: the region-repair assertion of the harness proof_journal_replay_crash_consistent.
// CEP:SECURITY: reads proof-owned bytes only.
fn assert_region_zero(backing: &[u8], geometry: &crate::superblock::Geometry) {
    let (offset, length) = journal::region_bounds(geometry);
    let region = backing.get(offset..offset + length).unwrap();
    for &byte in region {
        assert_eq!(byte, 0, "the journal region was not repaired to empty");
    }
}
