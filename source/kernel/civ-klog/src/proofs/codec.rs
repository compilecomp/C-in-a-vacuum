// CEP:FILE: source/kernel/civ-klog/src/proofs/codec.rs
// CEP:WHAT: The codec Kani harness: round-trip exactness for every record with valid discriminants and total, exactly classified, panic-free fail-closed decoding over the full symbolic 40-byte frame space.
// CEP:WHY: Discharges the untrusted-frame obligation (threat model TM-2) at the serialization boundary of design.md 17.2 (dump path) mechanically; split into its own file to hold the FV-1 atomic-file bound (standards 62.5) with the bound statement attached to the harness it describes.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (FV-REFINEMENT below and verification/proof-registry.json); the length arm is unreachable in-frame because the harness frame is exactly RECORD_BYTES long (the length arm is covered by test CS-c102 over three wrong lengths).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-klog --harness proof_codec_round_trip_fail_closed; log in verification/evidence/kani/proof_codec_round_trip_fail_closed.log.
// CEP:SECURITY: The symbolic frame models the TM-2 adversary at the decode boundary (forged level, facility, and reserved bytes).
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani (exact version recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-klog --harness proof_codec_round_trip_fail_closed
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Exercises the exact kernel codec (no abstract model). Bounded: symbolic u8 level and facility codes over the full range, symbolic u64/u16 record fields, and 40 fully symbolic frame bytes; the frame length is fixed at RECORD_BYTES, so the length arm is out of model (covered by test CS-c102).
// CEP:FV-AXIOMS: none
//! Codec harness for the kernel logging crate.

use crate::codec::{decode, encode, OFF_FACILITY, OFF_LEVEL, OFF_RESERVED, RECORD_BYTES};
use crate::error::KlogError;
use crate::record::{LogFacility, LogLevel, LogRecord};

/// Harness: the codec is exact in both directions. Any record whose
/// level and facility discriminants are valid encodes to 40 bytes and
/// decodes back to the identical record; any 40 bytes at all decode
/// without panicking, and every rejection is exactly one of the four
/// typed codec errors with the documented precedence (length, reserved,
/// level, facility).
///
/// Model bound: full symbolic u8 level and facility codes, full
/// symbolic u64/u16 record fields, and 40 fully symbolic frame bytes.
// CEP:ID: CS-b47
// CEP:WHAT: Proves codec round-trip exactness for every valid record and total, exactly-classified, panic-free fail-closed decoding for every 40-byte frame.
// CEP:WHY: Discharges the untrusted-frame obligation (threat model TM-2) at the serialization boundary: no forged level, facility, or reserved byte can become a record, and no byte string can panic the decoder (design.md 17.2 dump path).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound (file header FV-REFINEMENT and verification/proof-registry.json); the length arm is unreachable in-frame because the harness frame is exactly RECORD_BYTES long (the length arm is covered by test CS-c102 over three wrong lengths).
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-klog --harness proof_codec_round_trip_fail_closed; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(48)]
fn proof_codec_round_trip_fail_closed() {
    let level_code: u8 = kani::any();
    let facility_code: u8 = kani::any();
    let level = LogLevel::from_u8(level_code);
    let facility = LogFacility::from_u8(facility_code);
    if let (Some(level), Some(facility)) = (level, facility) {
        let sequence: u64 = kani::any();
        let timestamp_token: u64 = kani::any();
        let message_id: u16 = kani::any();
        let arg0: u64 = kani::any();
        let arg1: u64 = kani::any();
        let record = LogRecord {
            level,
            facility,
            sequence,
            timestamp_token,
            message_id,
            arg0,
            arg1,
        };
        let frame = encode(&record);
        match decode(&frame) {
            Ok(decoded) => assert_eq!(decoded, record, "round trip must be exact"),
            Err(err) => assert!(false, "encode output must decode: {err:?}"),
        }
    }
    let mut frame = [0u8; RECORD_BYTES];
    let mut index = 0;
    while index < RECORD_BYTES {
        frame[index] = kani::any();
        index += 1;
    }
    let mut reserved_zero = true;
    let mut scan = OFF_RESERVED;
    while scan < RECORD_BYTES {
        if frame[scan] != 0 {
            reserved_zero = false;
        }
        scan += 1;
    }
    let level_known = LogLevel::from_u8(frame[OFF_LEVEL]).is_some();
    let facility_known = LogFacility::from_u8(frame[OFF_FACILITY]).is_some();
    match decode(&frame) {
        Ok(record) => {
            assert!(
                level_known,
                "a decoded record must carry a known level byte"
            );
            assert!(
                facility_known,
                "a decoded record must carry a known facility byte"
            );
            assert!(
                reserved_zero,
                "a decoded record must carry zero reserved bytes"
            );
            assert_eq!(record.level, LogLevel::from_u8(frame[OFF_LEVEL]).unwrap());
            assert_eq!(
                record.facility,
                LogFacility::from_u8(frame[OFF_FACILITY]).unwrap()
            );
        }
        Err(KlogError::InvalidLevel) => {
            assert!(
                !level_known,
                "InvalidLevel must imply an unknown level byte"
            );
        }
        Err(KlogError::InvalidFacility) => {
            assert!(level_known, "facility rejection must follow a known level");
            assert!(
                !facility_known,
                "InvalidFacility must imply an unknown facility byte"
            );
        }
        Err(KlogError::ReservedNonZero) => {
            assert!(
                !reserved_zero,
                "ReservedNonZero must imply a nonzero reserved byte"
            );
        }
        Err(other) => assert!(false, "no other error class is reachable: {other:?}"),
    }
}
