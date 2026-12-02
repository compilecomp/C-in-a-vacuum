// CEP:FILE: source/kernel/civ-fs/src/journal.rs
// CEP:WHAT: The CIVFS write-ahead journal: fixed-size checksummed transaction records (BEGIN, block WRITE with target and full payload, COMMIT) appended under monotonic sequence and open-transaction rules, and the two-pass crash recovery that replays exactly the committed transactions in journal order, discards torn and partial trailing transactions, repairs the region, and is idempotent.
// CEP:WHY: design.md 6.3 journaling, transaction semantics, metadata ordering, and crash recovery: every mutation journals its full effect (data and metadata block writes) and writes the COMMIT marker before any in-place application, so a crash between COMMIT and application is recovered by replay and a crash before COMMIT leaves the backing untouched; design.md 6.4 crash consistency and threat model TM-1 make every journal byte untrusted, so recovery validates the whole log structurally before applying a single write.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: appends return JournalFull (no record space or the per-transaction op cap), JournalSequenceStale (sequence not above the last, or not the open transaction), JournalNoCommit (BEGIN while a transaction is open, or WRITE/COMMIT without one), or BufferTooSmall (region or payload length mismatch); recover returns ReplayMismatch for any structurally inconsistent record (unknown kind, nonzero reserved bytes, records outside the open transaction, op index skip, non-monotonic or saturated sequence, write target outside the writable region, non-empty record carrying the empty kind, nonzero trailing region bytes) with no mutation before the validation pass accepts the log; a torn or all-zero record ends the log and discards the trailing remainder without error; never panics.
// CEP:ASSUMES: The journal region lies immediately after the superblock (fixed start), so every replay target (bitmap, inode table, data blocks) is after the region and recovery reborrows one contiguous suffix; one transaction must fit in the whole region (eager checkpoint: the region is reset after a transaction applies); sequence numbers are monotonic within one journal generation and restart after mount (cross-generation sequence stability is ticket CEP-139); the checksum detects torn writes and corruption, but a deliberately forged self-consistent journal is accepted within the documented TM-1 residual (the cryptographic integrity boundary is ticket CEP-140).
// CEP:COST: appends are O(record) checksum passes; recovery is two O(records) scans, each with an O(record size) checksum pass per record and O(block size) payload copies for applied writes, then one O(region) zeroing.
// CEP:EVIDENCE: crash-consistency matrix in tests/fs_tests.rs (crash before commit discards, crash after commit replays, replay is idempotent, forged journals fail closed); Kani harness proof_journal_replay_crash_consistent pins the exact committed-prefix replay, partial-tail discard, and idempotence over bounded symbolic journal contents.
// CEP:SECURITY: Journal bytes are untrusted device input (threat model TM-1): recovery validates every record (checksum, kind, sequence, op order, target range) before applying anything and applies only committed transactions; the commit marker is the integrity boundary for crash consistency.

//! Write-ahead journal and crash recovery of CIVFS.

use crate::checksum::checksum_bytes;
use crate::codec::{read_u32_le, write_u32_le};
use crate::error::FsError;
use crate::superblock::{Geometry, MAX_BLOCK_SIZE};

/// Bytes of the fixed record header.
pub const JOURNAL_HEADER_SIZE: usize = 16;
/// Byte offset of the record kind.
pub const JREC_KIND_OFF: usize = 0;
/// Byte offset of the sequence field.
pub const JREC_SEQ_OFF: usize = 1;
/// Byte offset of the op-index field.
pub const JREC_OP_OFF: usize = 5;
/// Byte offset of the target-block field.
pub const JREC_TARGET_OFF: usize = 6;
/// Byte offset of the record checksum field.
pub const JREC_CHECKSUM_OFF: usize = 10;
/// Length of the checksum field.
pub const JREC_CHECKSUM_LEN: usize = 4;
/// First byte of the reserved header tail (must be zero).
pub const JREC_RESERVED_OFF: usize = 14;
/// Record kind value of the all-zero empty record.
pub const JOURNAL_REC_EMPTY: u8 = 0;
/// Record kind value of a transaction BEGIN.
pub const JOURNAL_REC_BEGIN: u8 = 1;
/// Record kind value of one block write.
pub const JOURNAL_REC_WRITE: u8 = 2;
/// Record kind value of a transaction COMMIT marker.
pub const JOURNAL_REC_COMMIT: u8 = 3;
/// Highest record kind value the recovery accepts.
pub const JOURNAL_REC_KIND_MAX: u8 = 3;
/// First sequence number of a fresh journal generation.
pub const JOURNAL_FIRST_SEQ: u32 = 1;
/// Largest sequence number accepted (the domain excludes saturation so the
/// next sequence always exists).
pub const JOURNAL_LAST_SEQ: u32 = u32::MAX - 1;
/// Per-transaction WRITE op cap of the append path.
pub const JOURNAL_MAX_TXN_OPS: u8 = 16;
/// Largest record size over the model block-size bound (stack buffer bound
/// of the record checksum helper).
pub const JOURNAL_MAX_RECORD_SIZE: usize = JOURNAL_HEADER_SIZE + MAX_BLOCK_SIZE as usize;

/// Record geometry of one journal: fixed record size, record capacity, and
/// total region bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct JournalLayout {
    /// Record size in bytes (header plus one block payload).
    pub record_size: usize,
    /// Number of whole records the region holds.
    pub capacity: usize,
    /// Total region bytes (journal blocks times block size).
    pub byte_len: usize,
}

/// Append cursor state carried by the filesystem facade.
///
/// `open_seq` is the sequence of the transaction currently being appended
/// (`None` between transactions); `next_seq` is the smallest sequence the
/// next BEGIN may use; `used` is the count of appended records; `txn_ops`
/// is the op index the next WRITE will carry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct JournalCursor {
    /// Open transaction sequence, if any.
    pub open_seq: Option<u32>,
    /// Smallest acceptable next BEGIN sequence.
    pub next_seq: u32,
    /// Appended record count.
    pub used: usize,
    /// Op index of the next WRITE in the open transaction.
    pub txn_ops: u8,
}

/// Recovery outcome: committed transaction count, applied write count, and
/// the next sequence for the fresh generation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    /// Transactions replayed (those with a COMMIT marker).
    pub committed_txns: u32,
    /// Block writes applied by the replay.
    pub applied_writes: u32,
    /// Sequence the next appended BEGIN must exceed.
    pub next_seq: u32,
}

/// Computes the record layout of a geometry's journal region.
// CEP:WHAT: Derives record size, capacity, and region length from the validated geometry.
// CEP:WHY: The append and recovery paths share one exact layout; the geometry validation guarantees at least three records.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over validated geometries.
// CEP:ASSUMES: geometry came from the superblock validation (record capacity at least three).
// CEP:COST: O(1) divide.
// CEP:EVIDENCE: layout agreement assertions in tests/fs_tests.rs.
// CEP:SECURITY: derived from validated fields only.
pub fn layout_for(geometry: &Geometry) -> JournalLayout {
    let record_size = JOURNAL_HEADER_SIZE + geometry.block_bytes();
    let byte_len = geometry.journal_blocks as usize * geometry.block_bytes();
    JournalLayout {
        record_size,
        capacity: byte_len / record_size,
        byte_len,
    }
}

/// A fresh cursor for a new journal generation.
// CEP:WHAT: Builds the initial cursor state of an empty journal generation.
// CEP:WHY: The facade and the proofs need one named constructor for the closed state (no open transaction, given first sequence, zero used records).
// CEP:STATUS: complete
// CEP:FAILURE: none; total.
// CEP:ASSUMES: the journal region is empty (fresh format or after recovery).
// CEP:COST: O(1).
// CEP:EVIDENCE: used by mount, the commit path, and the Kani harness proof_journal_replay_crash_consistent.
// CEP:SECURITY: none; constructed state.
pub fn fresh_cursor(next_seq: u32) -> JournalCursor {
    JournalCursor {
        open_seq: None,
        next_seq,
        used: 0,
        txn_ops: 0,
    }
}

/// Appends a BEGIN record for a new transaction.
///
/// The sequence must be at or above the cursor's next sequence (strictly
/// above every previous sequence; the domain excludes saturation so the
/// next sequence always exists) and no transaction may be open.
// CEP:ID: CS-d219
// CEP:WHAT: Validates the open-transaction and monotonic-sequence rules and encodes one BEGIN record at the cursor position.
// CEP:WHY: design.md 6.3 transaction semantics: a transaction starts with BEGIN under a monotonic sequence so recovery can order replays exactly (threat model TM-2 callers cannot append out of order).
// CEP:STATUS: complete
// CEP:FAILURE: JournalNoCommit when a transaction is already open; JournalSequenceStale when the sequence is below next_seq or saturated; JournalFull when no record space remains; BufferTooSmall when the region slice is shorter than the layout; no mutation on any rejection.
// CEP:ASSUMES: The region slice is the whole journal region of the geometry.
// CEP:COST: O(record size) checksum pass.
// CEP:EVIDENCE: append validation matrix in tests/fs_tests.rs.
// CEP:SECURITY: Untrusted caller arguments (threat model TM-2); typed, transactional rejections.
pub fn append_begin(
    region: &mut [u8],
    layout: &JournalLayout,
    cursor: &mut JournalCursor,
    seq: u32,
) -> Result<(), FsError> {
    if region.len() < layout.byte_len {
        return Err(FsError::BufferTooSmall);
    }
    if cursor.open_seq.is_some() {
        return Err(FsError::JournalNoCommit);
    }
    if seq < cursor.next_seq || seq > JOURNAL_LAST_SEQ {
        return Err(FsError::JournalSequenceStale);
    }
    if cursor.used >= layout.capacity {
        return Err(FsError::JournalFull);
    }
    encode_record(
        region,
        layout,
        cursor.used,
        JOURNAL_REC_BEGIN,
        seq,
        0,
        0,
        &[],
    )?;
    cursor.open_seq = Some(seq);
    cursor.next_seq = seq + 1;
    cursor.used += 1;
    cursor.txn_ops = 0;
    Ok(())
}

/// Appends one WRITE record: the target block and the full new content.
// CEP:ID: CS-d220
// CEP:WHAT: Validates the open-transaction, sequence, payload-length, op-cap, and space rules and encodes one WRITE record carrying the target block and payload.
// CEP:WHY: design.md 6.3 journaling and metadata ordering: every block mutation (data, bitmap, inode table) journals its full new content before any in-place application, which is what makes crash recovery exact.
// CEP:STATUS: complete
// CEP:FAILURE: JournalNoCommit without an open transaction; JournalSequenceStale when the sequence is not the open transaction; BufferTooSmall for a payload length other than the block size or a short region; JournalFull at the op cap or record-space exhaustion; no mutation on any rejection.
// CEP:ASSUMES: The target block is inside the writable region (the facade guarantees it; recovery re-validates every target).
// CEP:COST: O(record size) checksum pass.
// CEP:EVIDENCE: append validation and crash-consistency matrix in tests/fs_tests.rs; Kani harness proof_journal_replay_crash_consistent.
// CEP:SECURITY: Untrusted caller arguments (threat model TM-2); typed, transactional rejections.
pub fn append_write(
    region: &mut [u8],
    layout: &JournalLayout,
    cursor: &mut JournalCursor,
    seq: u32,
    target_block: u32,
    payload: &[u8],
) -> Result<(), FsError> {
    if region.len() < layout.byte_len {
        return Err(FsError::BufferTooSmall);
    }
    let open = match cursor.open_seq {
        Some(open) => open,
        None => return Err(FsError::JournalNoCommit),
    };
    if seq != open {
        return Err(FsError::JournalSequenceStale);
    }
    if cursor.used >= layout.capacity {
        return Err(FsError::JournalFull);
    }
    let payload_len = layout.record_size - JOURNAL_HEADER_SIZE;
    if payload.len() != payload_len {
        return Err(FsError::BufferTooSmall);
    }
    if cursor.txn_ops >= JOURNAL_MAX_TXN_OPS {
        return Err(FsError::JournalFull);
    }
    encode_record(
        region,
        layout,
        cursor.used,
        JOURNAL_REC_WRITE,
        seq,
        cursor.txn_ops,
        target_block,
        payload,
    )?;
    cursor.txn_ops += 1;
    cursor.used += 1;
    Ok(())
}

/// Appends the COMMIT marker that makes the open transaction durable.
// CEP:ID: CS-d221
// CEP:WHAT: Validates the open-transaction, sequence, and space rules and encodes one COMMIT record echoing the open transaction and its op count.
// CEP:WHY: design.md 6.3 transaction semantics and metadata ordering: the COMMIT marker is the durability point; the in-place application happens only after it, and recovery replays exactly the transactions that carry it.
// CEP:STATUS: complete
// CEP:FAILURE: JournalNoCommit without an open transaction; JournalSequenceStale when the sequence is not the open transaction; JournalFull without record space; BufferTooSmall for a short region; no mutation on any rejection.
// CEP:ASSUMES: The region holds the whole open transaction.
// CEP:COST: O(record size) checksum pass.
// CEP:EVIDENCE: crash-after-commit replay in tests/fs_tests.rs; Kani harness proof_journal_replay_crash_consistent.
// CEP:SECURITY: The marker is the integrity boundary for crash consistency (TM-1 residual documented in the module header).
pub fn append_commit(
    region: &mut [u8],
    layout: &JournalLayout,
    cursor: &mut JournalCursor,
    seq: u32,
) -> Result<(), FsError> {
    if region.len() < layout.byte_len {
        return Err(FsError::BufferTooSmall);
    }
    let open = match cursor.open_seq {
        Some(open) => open,
        None => return Err(FsError::JournalNoCommit),
    };
    if seq != open {
        return Err(FsError::JournalSequenceStale);
    }
    if cursor.used >= layout.capacity {
        return Err(FsError::JournalFull);
    }
    encode_record(
        region,
        layout,
        cursor.used,
        JOURNAL_REC_COMMIT,
        seq,
        cursor.txn_ops,
        0,
        &[],
    )?;
    cursor.open_seq = None;
    cursor.used += 1;
    Ok(())
}

/// Resets the region to the empty journal (eager checkpoint).
///
/// Zeroes the journal region the layout describes (at most the slice
/// holds) and closes the cursor's open transaction without touching the
/// sequence floor.
// CEP:WHAT: Zeroes the journal region bytes the layout covers and closes the cursor's open transaction without touching the sequence floor.
// CEP:WHY: design.md 6.3 crash recovery: after a transaction applies in place the region is reclaimed, and recovery repairs torn tails to the same state; the model resets rather than wraps (wraparound is ticket CEP-139).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over any region slice (zeroes the layout's region bytes the slice covers).
// CEP:ASSUMES: The region slice is the whole journal region of the geometry.
// CEP:COST: O(region length) fill.
// CEP:EVIDENCE: reset behavior in tests/fs_tests.rs.
// CEP:SECURITY: Writes zeros only.
pub fn reset(region: &mut [u8], layout: &JournalLayout, cursor: &mut JournalCursor) {
    for byte in region.iter_mut().take(layout.byte_len) {
        *byte = 0;
    }
    cursor.open_seq = None;
    cursor.used = 0;
    cursor.txn_ops = 0;
}

/// Byte bounds of the journal region inside a backing store.
// CEP:WHAT: Computes the (offset, length) byte span of the journal region for the geometry.
// CEP:WHY: The facade and the crash-simulation tests slice the region for direct appends; one named computation keeps the arithmetic identical everywhere.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over validated geometries.
// CEP:ASSUMES: geometry validated.
// CEP:COST: O(1).
// CEP:EVIDENCE: crash-simulation scenarios in tests/fs_tests.rs.
// CEP:SECURITY: derived from validated fields only.
pub fn region_bounds(geometry: &Geometry) -> (usize, usize) {
    let offset = geometry.journal_start as usize * geometry.block_bytes();
    let length = geometry.journal_blocks as usize * geometry.block_bytes();
    (offset, length)
}

// CEP:ID: CS-d222
// CEP:WHAT: Encodes one journal record at a slot (kind, sequence, op index, target, payload) with the checksum over the whole record except the checksum field.
// CEP:WHY: design.md 6.3 checksums over journal records make torn writes and corruption detectable at recovery before any record is trusted (threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: BufferTooSmall when the record slot does not fit the region; never panics.
// CEP:ASSUMES: The caller validated the record slot index and the payload length (block-sized for WRITE, empty for the markers).
// CEP:COST: O(record size) writes plus the checksum pass.
// CEP:EVIDENCE: record round-trips in tests/fs_tests.rs and the Kani harness proof_journal_replay_crash_consistent.
// CEP:SECURITY: Writes caller-validated fields; the checksum is the corruption boundary (ticket CEP-140 for the cryptographic limit).
#[allow(clippy::too_many_arguments)]
fn encode_record(
    region: &mut [u8],
    layout: &JournalLayout,
    index: usize,
    kind: u8,
    seq: u32,
    op_index: u8,
    target_block: u32,
    payload: &[u8],
) -> Result<(), FsError> {
    let start = index * layout.record_size;
    let end = start
        .checked_add(layout.record_size)
        .ok_or(FsError::JournalFull)?;
    let record = region.get_mut(start..end).ok_or(FsError::BufferTooSmall)?;
    for byte in record.iter_mut() {
        *byte = 0;
    }
    record[JREC_KIND_OFF] = kind;
    write_u32_le(record, JREC_SEQ_OFF, seq).ok_or(FsError::BufferTooSmall)?;
    record[JREC_OP_OFF] = op_index;
    write_u32_le(record, JREC_TARGET_OFF, target_block).ok_or(FsError::BufferTooSmall)?;
    let payload_area = record
        .get_mut(JOURNAL_HEADER_SIZE..)
        .ok_or(FsError::BufferTooSmall)?;
    if payload.len() > payload_area.len() {
        return Err(FsError::BufferTooSmall);
    }
    for (offset, &byte) in payload.iter().enumerate() {
        payload_area[offset] = byte;
    }
    let checksum = record_checksum(record);
    write_u32_le(record, JREC_CHECKSUM_OFF, checksum).ok_or(FsError::BufferTooSmall)?;
    Ok(())
}

// CEP:ID: CS-d223
// CEP:WHAT: Runs the recovery state machine over the journal region, optionally applying committed transactions to the post-journal data area, and validates the trailing region bytes.
// CEP:WHY: design.md 6.3 crash recovery: replay applies exactly the transactions with a COMMIT marker in journal order, discards torn and partial tails, and is idempotent; design.md 6.4 and threat model TM-1 require full structural validation before any application, which the validate-only pass of recover provides.
// CEP:STATUS: complete
// CEP:FAILURE: ReplayMismatch for a structurally inconsistent record (unknown kind, nonzero reserved bytes, BEGIN inside an open transaction, WRITE or COMMIT without one, sequence not matching the open transaction or not above the last BEGIN, op index skip, write target outside the writable region, non-empty record carrying the empty kind, or nonzero trailing region bytes); a checksum-invalid or all-zero record ends the log (torn or clean tail) and discards the remainder without error; never panics.
// CEP:ASSUMES: The region slice is the whole journal region of the geometry; apply mode receives the contiguous suffix of the backing from the journal end with the journal end block as its base.
// CEP:COST: O(records) scan with an O(record size) checksum pass per record; apply mode adds O(block size) copies per committed WRITE plus a back-scan over the finished transaction.
// CEP:EVIDENCE: crash-consistency matrix in tests/fs_tests.rs; Kani harness proof_journal_replay_crash_consistent.
// CEP:SECURITY: Untrusted journal bytes (threat model TM-1); every record is checksummed and structurally validated before it can influence the backing.
fn scan_journal(
    region: &[u8],
    geometry: &Geometry,
    layout: &JournalLayout,
    apply: Option<(&mut [u8], u32)>,
) -> Result<RecoveryReport, FsError> {
    if region.len() < layout.byte_len {
        return Err(FsError::BufferTooSmall);
    }
    let mut open: Option<u32> = None;
    let mut last_seq: u32 = 0;
    let mut expected_op: usize = 0;
    let mut txn_start: usize = 0;
    let mut committed_txns: u32 = 0;
    let mut applied_writes: u32 = 0;
    let mut applier = apply;
    for index in 0..layout.capacity {
        let start = index * layout.record_size;
        let end = start + layout.record_size;
        let record = region.get(start..end).ok_or(FsError::BufferTooSmall)?;
        if record_is_zero(record) {
            break;
        }
        let stored = match read_u32_le(record, JREC_CHECKSUM_OFF) {
            Some(stored) => stored,
            None => return Err(FsError::BufferTooSmall),
        };
        if record_checksum(record) != stored {
            break;
        }
        let kind = record[JREC_KIND_OFF];
        if kind > JOURNAL_REC_KIND_MAX {
            return Err(FsError::ReplayMismatch);
        }
        if kind == JOURNAL_REC_EMPTY {
            return Err(FsError::ReplayMismatch);
        }
        if record[JREC_RESERVED_OFF] != 0 || record[JREC_RESERVED_OFF + 1] != 0 {
            return Err(FsError::ReplayMismatch);
        }
        let seq = match read_u32_le(record, JREC_SEQ_OFF) {
            Some(seq) => seq,
            None => return Err(FsError::BufferTooSmall),
        };
        if kind == JOURNAL_REC_BEGIN {
            if open.is_some() || seq <= last_seq || seq > JOURNAL_LAST_SEQ {
                return Err(FsError::ReplayMismatch);
            }
            open = Some(seq);
            last_seq = seq;
            expected_op = 0;
            txn_start = index;
            continue;
        }
        let open_seq = match open {
            Some(open_seq) => open_seq,
            None => return Err(FsError::ReplayMismatch),
        };
        if seq != open_seq {
            return Err(FsError::ReplayMismatch);
        }
        if kind == JOURNAL_REC_WRITE {
            let op_index = record[JREC_OP_OFF] as usize;
            if op_index != expected_op {
                return Err(FsError::ReplayMismatch);
            }
            let target = match read_u32_le(record, JREC_TARGET_OFF) {
                Some(target) => target,
                None => return Err(FsError::BufferTooSmall),
            };
            if target < geometry.journal_end() || target >= geometry.block_count {
                return Err(FsError::ReplayMismatch);
            }
            expected_op += 1;
            continue;
        }
        if let Some((data, data_base)) = applier.as_mut() {
            for write_index in (txn_start + 1)..index {
                let write_start = write_index * layout.record_size;
                let target = match read_u32_le(region, write_start + JREC_TARGET_OFF) {
                    Some(target) => target,
                    None => return Err(FsError::BufferTooSmall),
                };
                let block_offset = (target - *data_base) as usize * geometry.block_bytes();
                let target_area = data
                    .get_mut(block_offset..block_offset + geometry.block_bytes())
                    .ok_or(FsError::ReplayMismatch)?;
                let payload = region
                    .get(write_start + JOURNAL_HEADER_SIZE..write_start + layout.record_size)
                    .ok_or(FsError::ReplayMismatch)?;
                for (offset, &byte) in payload.iter().enumerate() {
                    target_area[offset] = byte;
                }
                applied_writes += 1;
            }
        }
        committed_txns += 1;
        open = None;
    }
    let tail = region
        .get(layout.capacity * layout.record_size..)
        .ok_or(FsError::BufferTooSmall)?;
    for &byte in tail {
        if byte != 0 {
            return Err(FsError::ReplayMismatch);
        }
    }
    Ok(RecoveryReport {
        committed_txns,
        applied_writes,
        next_seq: last_seq + 1,
    })
}

/// Recovers the journal of a backing store.
///
/// Runs a validate-only pass over the region, then (only if the log is
/// structurally sound) an applying pass that replays committed
/// transactions into the post-journal area, then repairs the region to
/// the empty journal. A structurally invalid journal fails closed with no
/// mutation; torn or clean tails are discarded; replay is idempotent.
///
/// Cost: two O(records) scans plus payload copies, then one O(region)
/// zeroing.
// CEP:ID: CS-d224
// CEP:WHAT: Recovers the journal of a backing store: a validate-only pass over the region, then (only if the log is structurally sound) an applying pass that replays committed transactions into the post-journal area, then repair of the region to the empty journal.
// CEP:WHY: design.md 6.3 crash recovery and design.md 6.4 crash consistency: mount-time recovery replays exactly the committed transactions, discards partial trailing transactions (crash before COMMIT), leaves the backing untouched for any structurally invalid journal (fail closed), and is idempotent because the replayed region is reset to empty and content writes are content-stable.
// CEP:STATUS: complete
// CEP:FAILURE: BufferTooSmall when the backing is shorter than the journal region needs; ReplayMismatch, with no mutation (the validate pass rejects before any application), for a structurally invalid journal; a torn or clean tail is discarded, not an error; never panics.
// CEP:ASSUMES: The journal region starts at the geometry journal start; every WRITE target is validated into the writable region; mount re-validates the metadata structures after recovery because a forged journal payload can write arbitrary checksummed metadata bytes (the documented post-recovery validation order).
// CEP:COST: two O(records) scans plus payload copies, then one O(region) zeroing.
// CEP:EVIDENCE: crash-consistency and idempotence matrix in tests/fs_tests.rs; Kani harness proof_journal_replay_crash_consistent.
// CEP:SECURITY: Untrusted journal bytes (threat model TM-1); validation before application; fail closed on structural inconsistency.
pub fn recover(backing: &mut [u8], geometry: &Geometry) -> Result<RecoveryReport, FsError> {
    let layout = layout_for(geometry);
    let (offset, length) = region_bounds(geometry);
    let region_end = offset.checked_add(length).ok_or(FsError::BackingTooSmall)?;
    if backing.len() < region_end {
        return Err(FsError::BackingTooSmall);
    }
    {
        let region = backing
            .get(offset..region_end)
            .ok_or(FsError::BackingTooSmall)?;
        scan_journal(region, geometry, &layout, None)?;
    }
    let (_, rest) = backing.split_at_mut(offset);
    let (region, data) = rest.split_at_mut(length);
    let report = scan_journal(
        region,
        geometry,
        &layout,
        Some((data, geometry.journal_end())),
    )?;
    for byte in region.iter_mut() {
        *byte = 0;
    }
    Ok(report)
}

// CEP:WHAT: Checks one record for the all-zero empty state.
// CEP:WHY: The empty record is the clean end-of-log marker; a nonzero record must not be confused with it.
// CEP:STATUS: complete
// CEP:FAILURE: none; total.
// CEP:ASSUMES: The record slice is record-sized.
// CEP:COST: O(record size).
// CEP:EVIDENCE: clean-tail scenarios in tests/fs_tests.rs.
// CEP:SECURITY: Reads untrusted bytes.
fn record_is_zero(record: &[u8]) -> bool {
    for &byte in record {
        if byte != 0 {
            return false;
        }
    }
    true
}

// CEP:WHAT: Computes the record checksum over a stack copy with the checksum field zeroed.
// CEP:WHY: The record checksum covers every record byte except its own field; a fixed stack buffer keeps the computation allocation-free over the model record-size bound.
// CEP:STATUS: complete
// CEP:FAILURE: Returns the folded zero state for an oversized record (unreachable over the validated block-size bound); never panics.
// CEP:ASSUMES: record length is at most JOURNAL_MAX_RECORD_SIZE (the block-size bound).
// CEP:COST: O(record size) copy plus the checksum pass.
// CEP:EVIDENCE: every append and scan path in this module.
// CEP:SECURITY: The checksum detects torn writes and corruption (threat model TM-1); forgery of a self-consistent record is the documented residual (ticket CEP-140).
fn record_checksum(record: &[u8]) -> u32 {
    if record.len() > JOURNAL_MAX_RECORD_SIZE {
        return 0;
    }
    let mut buffer = [0; JOURNAL_MAX_RECORD_SIZE];
    buffer[..record.len()].copy_from_slice(record);
    for byte in &mut buffer[JREC_CHECKSUM_OFF..JREC_CHECKSUM_OFF + JREC_CHECKSUM_LEN] {
        *byte = 0;
    }
    checksum_bytes(&buffer[..record.len()])
}
