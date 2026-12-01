// CEP:FILE: source/kernel/civ-klog/src/codec.rs
// CEP:WHAT: The 40-byte little-endian codec for LogRecord: total, panic-free encode and fail-closed decode (length, level and facility discriminants, and reserved-byte validation, each with its own typed error).
// CEP:WHY: The crash-dump path (design.md 17.2) serializes fixed-format records to untrusted-adjacent storage and reads them back; a total codec with closed-set validation is what makes the record layer's fixed-format decision (no dynamic formatting) carry across the serialization boundary instead of eroding into byte-level ambiguity.
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: encode never fails (a fixed-size frame over plain data). decode returns KlogError::InvalidBuffer for any length other than 40, KlogError::ReservedNonZero when a reserved byte is nonzero, KlogError::InvalidLevel for an unknown level byte, and KlogError::InvalidFacility for an unknown facility byte; no decode path panics.
// CEP:ASSUMES: Little-endian byte order (the frame is defined that way, not detected); the frame layout is the constants below and is part of the wire contract; every byte of the frame is either a defined field or reserved-zero.
// CEP:COST: encode and decode are O(1): 40 byte stores or loads, no branches beyond validation, no allocation, no locks; loop-based field copies are fixed-trip-count (8, 2, 1, 4 iterations).
// CEP:EVIDENCE: round-trip and fail-closed assertions in test_codec_round_trip_fail_closed (tests/klog_tests.rs); Kani harness CS-b47 proves round-trip exactness and no panic over the full symbolic byte space.
// CEP:SECURITY: Decoded frames are untrusted input (threat model TM-2): discriminants are validated against the closed level and facility sets and reserved bytes against zero before a LogRecord exists; validation ordering (length, reserved, level, facility) is fixed and documented.

//! Fixed 40-byte little-endian codec for the kernel log record.

use crate::error::KlogError;
use crate::record::{LogFacility, LogLevel, LogRecord};

/// The exact frame size: 4 u64 fields (32 bytes), one u16 message id
/// (2 bytes), one u8 level, one u8 facility, and 4 reserved-zero bytes.
pub const RECORD_BYTES: usize = 40;

/// Byte offset of the sequence field.
const OFF_SEQUENCE: usize = 0;
/// Byte offset of the timestamp token field.
const OFF_TIMESTAMP: usize = 8;
/// Byte offset of the arg0 field.
const OFF_ARG0: usize = 16;
/// Byte offset of the arg1 field.
const OFF_ARG1: usize = 24;
/// Byte offset of the message id field.
const OFF_MESSAGE_ID: usize = 32;
/// Byte offset of the level field (part of the wire contract).
pub const OFF_LEVEL: usize = 34;
/// Byte offset of the facility field (part of the wire contract).
pub const OFF_FACILITY: usize = 35;
/// Byte offset of the reserved-zero region (part of the wire contract).
pub const OFF_RESERVED: usize = 36;
/// Width of one u64 field in bytes.
const U64_BYTES: usize = 8;
/// Width of one u8 field in bytes.
const U8_BYTES: usize = 1;
/// Bit width of one byte.
const U8_BITS: usize = 8;
/// The zero byte every reserved frame byte must equal.
const ZERO_U8: u8 = 0;
/// Mask selecting the low byte of a u16.
const LOW_BYTE_MASK: u16 = 0xFF;

/// Encodes one record into a fresh 40-byte little-endian frame.
///
/// Total: no failure path, no panic. The reserved region is written as
/// zero, so `decode(encode(record))` is the identity for every record.
// CEP:ID: CS-a123
// CEP:WHAT: Encodes one LogRecord into a fixed 40-byte little-endian frame.
// CEP:WHY: The crash-dump writer (design.md 17.2) and the serial sink (ticket CEP-119) need a byte-exact serialization; a fixed-size frame over plain data is the only encode that carries the crate's no-dynamic-formatting decision across the serialization boundary (standards Law 1).
// CEP:STATUS: complete
// CEP:FAILURE: none; encode is total over every LogRecord value (the closed enumerations guarantee valid discriminant bytes).
// CEP:ASSUMES: Little-endian target byte order is the frame definition, not an observation; offsets are the constants above.
// CEP:COST: O(1): 40 byte stores through fixed-trip-count loops (four 8-step u64 copies, one 2-step u16 copy, two 1-step u8 stores); no allocation.
// CEP:EVIDENCE: round-trip assertions in test_codec_round_trip_fail_closed; harness CS-b47 (round-trip exactness over symbolic records).
// CEP:SECURITY: Encode direction only: fields are typed values from the closed sets, so no validation is needed or bypassed.
pub fn encode(record: &LogRecord) -> [u8; RECORD_BYTES] {
    let mut frame = [0u8; RECORD_BYTES];
    put_u64(&mut frame, OFF_SEQUENCE, record.sequence);
    put_u64(&mut frame, OFF_TIMESTAMP, record.timestamp_token);
    put_u64(&mut frame, OFF_ARG0, record.arg0);
    put_u64(&mut frame, OFF_ARG1, record.arg1);
    put_u16(&mut frame, OFF_MESSAGE_ID, record.message_id);
    put_u8(&mut frame, OFF_LEVEL, record.level.as_u8());
    put_u8(&mut frame, OFF_FACILITY, record.facility.as_u8());
    frame
}

/// Decodes one 40-byte frame into a record, fail closed on any
/// structural violation.
///
/// Validation order is fixed: frame length, reserved-zero bytes, level
/// discriminant, facility discriminant. A `Ok` result implies the frame
/// was produced by [`encode`] (the mapping is injective).
// CEP:ID: CS-a124
// CEP:WHAT: Decodes a 40-byte frame into a LogRecord, validating length, reserved bytes, and both closed-set discriminants, each with its own typed error.
// CEP:WHY: Frames read back from storage or a serial sink are untrusted (threat model TM-2); fail-closed validation before construction is the difference between a forged severity or source and a typed rejection (design.md 17.2 crash recorder trust boundary).
// CEP:STATUS: complete
// CEP:FAILURE: KlogError::InvalidBuffer when the slice length differs from RECORD_BYTES; KlogError::ReservedNonZero when any reserved byte is nonzero; KlogError::InvalidLevel and KlogError::InvalidFacility for unknown discriminant bytes; no path panics (all indexing follows the length check).
// CEP:ASSUMES: The frame layout and little-endian order are the encode contract; reserved bytes are zero on valid frames.
// CEP:COST: O(1): one length comparison, a 4-step reserved scan, two closed-set matches, and 40 byte loads through fixed-trip-count loops; no allocation.
// CEP:EVIDENCE: fail-closed matrix in test_codec_round_trip_fail_closed (bad level, bad facility, nonzero reserved, three wrong lengths); harness CS-b47 (no panic over the full symbolic byte space, exact classification).
// CEP:SECURITY: No decoded record exists unless every byte of the frame is accounted for by the defined layout and both discriminants are in the closed sets.
pub fn decode(bytes: &[u8]) -> Result<LogRecord, KlogError> {
    if bytes.len() != RECORD_BYTES {
        return Err(KlogError::InvalidBuffer);
    }
    if reserved_nonzero(bytes) {
        return Err(KlogError::ReservedNonZero);
    }
    let level = match LogLevel::from_u8(get_u8(bytes, OFF_LEVEL)) {
        Some(level) => level,
        None => return Err(KlogError::InvalidLevel),
    };
    let facility = match LogFacility::from_u8(get_u8(bytes, OFF_FACILITY)) {
        Some(facility) => facility,
        None => return Err(KlogError::InvalidFacility),
    };
    Ok(LogRecord {
        level,
        facility,
        sequence: get_u64(bytes, OFF_SEQUENCE),
        timestamp_token: get_u64(bytes, OFF_TIMESTAMP),
        message_id: get_u16(bytes, OFF_MESSAGE_ID),
        arg0: get_u64(bytes, OFF_ARG0),
        arg1: get_u64(bytes, OFF_ARG1),
    })
}

// CEP:WHAT: Copies one u64 field into the frame at a fixed offset, little-endian.
// CEP:WHY: Fixed-trip-count loops keep the codec free of literals outside constants and panic-free by construction (indices bounded by the offset plus the field width).
// CEP:STATUS: complete
// CEP:FAILURE: none; offsets are the codec constants and the frame is RECORD_BYTES long, so indexing is in bounds.
// CEP:ASSUMES: offset + U64_BYTES <= RECORD_BYTES (guaranteed by the constants).
// CEP:COST: O(1): 8 byte stores.
// CEP:EVIDENCE: harness CS-b47 exercises every field offset symbolically.
fn put_u64(frame: &mut [u8; RECORD_BYTES], offset: usize, value: u64) {
    let bytes = value.to_le_bytes();
    let mut index = 0;
    while index < U64_BYTES {
        frame[offset + index] = bytes[index];
        index += 1;
    }
}

// CEP:WHAT: Loads one u64 field from a validated frame, little-endian.
// CEP:WHY: Fixed-trip-count loop, panic-free by the length check that precedes every decode call site.
// CEP:STATUS: complete
// CEP:FAILURE: none for slices of RECORD_BYTES length (decode checks first); shorter slices would panic, which is why the check is the first validation.
// CEP:ASSUMES: The caller validated the slice length (decode does; harness CS-b47 proves it).
// CEP:COST: O(1): 8 byte loads.
// CEP:EVIDENCE: harness CS-b47 (no panic over the full symbolic byte space).
fn get_u64(bytes: &[u8], offset: usize) -> u64 {
    let mut window = [0u8; U64_BYTES];
    let mut index = 0;
    while index < U64_BYTES {
        window[index] = bytes[offset + index];
        index += 1;
    }
    u64::from_le_bytes(window)
}

// CEP:WHAT: Copies one u16 field into the frame at a fixed offset, little-endian.
// CEP:WHY: The message id is the only u16 field; an explicit two-step copy keeps the wire order explicit and literal-free.
// CEP:STATUS: complete
// CEP:FAILURE: none; offsets are the codec constants.
// CEP:ASSUMES: offset plus the field width (2 bytes) is within RECORD_BYTES (guaranteed by the constants).
// CEP:COST: O(1): 2 byte stores.
// CEP:EVIDENCE: round-trip assertions on the message id field in test_codec_round_trip_fail_closed.
fn put_u16(frame: &mut [u8; RECORD_BYTES], offset: usize, value: u16) {
    put_u8(frame, offset, (value & LOW_BYTE_MASK) as u8);
    put_u8(frame, offset + U8_BYTES, (value >> U8_BITS) as u8);
}

// CEP:WHAT: Loads one u16 field from a validated frame, little-endian.
// CEP:WHY: The inverse of put_u16, explicit so the wire order is stated once in code.
// CEP:STATUS: complete
// CEP:FAILURE: none for slices of RECORD_BYTES length (decode checks first).
// CEP:ASSUMES: The caller validated the slice length (decode does).
// CEP:COST: O(1): 2 byte loads.
// CEP:EVIDENCE: round-trip assertions on the message id field in test_codec_round_trip_fail_closed.
fn get_u16(bytes: &[u8], offset: usize) -> u16 {
    let low = u16::from(bytes[offset]);
    let high = u16::from(bytes[offset + U8_BYTES]);
    low | (high << U8_BITS)
}

// CEP:WHAT: Stores one u8 field into the frame at a fixed offset.
// CEP:WHY: The level and facility fields are single bytes; one store each, no arithmetic.
// CEP:STATUS: complete
// CEP:FAILURE: none; offsets are the codec constants.
// CEP:ASSUMES: offset < RECORD_BYTES (guaranteed by the constants).
// CEP:COST: O(1): 1 byte store.
// CEP:EVIDENCE: harness CS-b47.
fn put_u8(frame: &mut [u8; RECORD_BYTES], offset: usize, value: u8) {
    frame[offset] = value;
}

// CEP:WHAT: Loads one u8 field from a validated frame.
// CEP:WHY: One indexed load; the length check in decode precedes every call.
// CEP:STATUS: complete
// CEP:FAILURE: none for slices of RECORD_BYTES length (decode checks first).
// CEP:ASSUMES: The caller validated the slice length (decode does).
// CEP:COST: O(1): 1 byte load.
// CEP:EVIDENCE: harness CS-b47.
fn get_u8(bytes: &[u8], offset: usize) -> u8 {
    bytes[offset]
}

// CEP:WHAT: Checks the reserved region (bytes 36..40) is all zero.
// CEP:WHY: Reserved bytes are part of the wire contract; nonzero reserved bytes are a forged or corrupted frame and must fail closed instead of being ignored (fail-closed decoding).
// CEP:STATUS: complete
// CEP:FAILURE: Returns true (nonzero found) or false; no panic (the scan is bounded by RECORD_BYTES and decode validated the length first).
// CEP:ASSUMES: The caller validated the slice length (decode does, before this scan).
// CEP:COST: O(1): 4 byte loads.
// CEP:EVIDENCE: reserved-byte rejection in test_codec_round_trip_fail_closed; harness CS-b47.
fn reserved_nonzero(bytes: &[u8]) -> bool {
    let mut index = OFF_RESERVED;
    while index < RECORD_BYTES {
        if bytes[index] != ZERO_U8 {
            return true;
        }
        index += 1;
    }
    false
}
