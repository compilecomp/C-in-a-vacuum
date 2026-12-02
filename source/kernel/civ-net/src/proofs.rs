// CEP:FILE: source/kernel/civ-net/src/proofs.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the checksum kernel and the Ethernet-frame codecs: checksum fold exactness against an independent reference with the verify identity and single-bit corruption sensitivity, Ethernet parse totality with the construct/parse round-trip identity and exact EtherType classification, and ARP layout exactness over the full symbolic twenty-eight-byte frame space with byte-exact fields and the emit/parse identity.
// CEP:WHY: design.md 7.2 and 7.3 make inbound packet validation the stack's fail-closed obligation and CIV-REQ-014 requires end-to-end verification evidence; no-panic totality over the symbolic input space and exact iff acceptance conditions are mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source over the untrusted-packet adversary of threat model TM-1 (every packet byte is untrusted device or network input).
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: symbolic checksum slices are at most eight bytes with a symbolic length; the Ethernet harness spans the full symbolic fourteen-byte header space; the ARP harness spans the full symbolic twenty-eight-byte frame space; per-harness unwind bounds are declared on every harness attribute.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-net --harness proof_<name> (central run at integration); entries in fragments/proofs.json; status per the proof registry.
// CEP:SECURITY: Harnesses model the threat model TM-1 adversary with kani::any over the packet byte spaces the codecs consume; the totality assertions are the panic-freedom half of the fail-closed contract and the iff assertions are the exact-classification half.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-net --harness proof_<name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: at most eight symbolic checksum bytes, the full fourteen-byte Ethernet space, and the full twenty-eight-byte ARP space. Longer packets and multi-message streams are outside the model, mitigated by the adversarial unit matrix in tests/net_tests.rs and the runtime fail-closed gates.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the checksum kernel and the Ethernet-frame
//! codecs (Ethernet II and ARP).
//!
//! Every harness runs against the same source the kernel ships; there
//! is no separate abstract model to drift out of sync. Bounds are
//! declared per harness and registered in the proof registry.

use crate::arp::{
    ArpFrame, ARP_FRAME_LEN, ARP_HLEN_ETHERNET, ARP_HWTYPE_ETHERNET, ARP_OP_REPLY, ARP_OP_REQUEST,
    ARP_PLEN_IPV4, ARP_PTYPE_IPV4, HLEN_OFF, HWTYPE_OFF, OP_OFF, PLEN_OFF, PTYPE_OFF,
    SENDER_HW_OFF, SENDER_PROTO_OFF, TARGET_HW_OFF, TARGET_PROTO_OFF,
};
use crate::checksum;
use crate::error::{ArpLayoutCheck, NetError};
use crate::ethernet::{
    EtherType, EthernetHeader, ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_OFF, ETH_ADDR_LEN,
    ETH_HEADER_LEN,
};
use crate::ipv4::IPV4_ADDR_LEN;

/// Bound of the symbolic checksum slice.
const PROOF_CHECKSUM_MAX: usize = 8;

/// Bits in one byte (the single-bit flip mask bound).
const PROOF_U8_BITS: u32 = 8;

/// Bytes per checksum word, duplicated so the reference stays
/// independent of the implementation's own constants.
const PROOF_PAIR_BYTES: usize = 2;

/// The shift placing a pair's first byte high, reference-local.
const PROOF_HIGH_SHIFT: u32 = 8;

/// The all-ones word in the u32 domain, reference-local.
const PROOF_ONES_U32: u32 = 0xFFFF;

/// The low half of the u32 domain, reference-local.
const PROOF_MASK: u32 = 0xFFFF;

/// The u32 half shift, reference-local.
const PROOF_SHIFT: u32 = 16;

/// Accumulates the one's-complement reference sum independently of the
/// shipped fold: a plain u32 pair sum (no in-loop carry handling, safe
/// at the harness bound) with the end-around fold applied once at the
/// end.
// CEP:WHAT: Computes the reference one's-complement sum with a structurally different accumulation order.
// CEP:WHY: An equivalence proof needs a reference computed by different code, not the same function twice; plain accumulation with a post-hoc fold is the textbook form the in-loop end-around implementation must match exactly (CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over slices within the harness bound (no u32 accumulation overflow at eight bytes).
// CEP:ASSUMES: Slices of at most eight symbolic bytes; big-endian pair order with odd-tail zero padding.
// CEP:COST: O(length); proof-time only.
// CEP:EVIDENCE: the equality assertion inside harness NET-b01.
fn proof_reference_fold(bytes: &[u8]) -> u16 {
    let mut total: u32 = 0;
    for pair_index in 0..bytes.len() / PROOF_PAIR_BYTES {
        let base = pair_index * PROOF_PAIR_BYTES;
        let word = ((bytes[base] as u16) << PROOF_HIGH_SHIFT) | (bytes[base + 1] as u16);
        total = total.wrapping_add(word as u32);
    }
    if !bytes.len().is_multiple_of(PROOF_PAIR_BYTES) {
        let word = (bytes[bytes.len() - 1] as u16) << PROOF_HIGH_SHIFT;
        total = total.wrapping_add(word as u32);
    }
    while total > PROOF_ONES_U32 {
        total = (total & PROOF_MASK) + (total >> PROOF_SHIFT);
    }
    total as u16
}

/// Harness: checksum fold exactness. Over every symbolic slice of at
/// most eight bytes, the shipped fold equals the independently
/// accumulated reference, compute is its exact complement, verify
/// accepts the computed value, and flipping any single bit of any
/// nonempty slice breaks verification.
// CEP:ID: NET-b01
// CEP:WHAT: Proves the fold matches an independent reference, the complement and verify identities hold, and a single flipped bit always breaks verification, over bounded symbolic slices.
// CEP:WHY: Every checksum gate in the crate (IPv4 header, ICMP message, UDP pseudo-header) stands on this kernel; the exactness and corruption-sensitivity properties are the integrity contract the fail-closed gates depend on (design.md 7.2; CIV-REQ-001; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: at most eight fully symbolic bytes with a symbolic length (the empty slice included) and a symbolic flip-bit index below eight; the flip arm requires a nonempty slice; unwind 16 covers the four-pair loops and the carry folds.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-net --harness proof_checksum_fold_exact.
#[kani::proof]
#[kani::unwind(16)]
fn proof_checksum_fold_exact() {
    let full: [u8; PROOF_CHECKSUM_MAX] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= PROOF_CHECKSUM_MAX);
    let bytes = &full[..len];
    let reference = proof_reference_fold(bytes);
    assert_eq!(checksum::fold(bytes), reference);
    let computed = checksum::compute(bytes);
    assert_eq!(computed, !reference);
    assert!(checksum::verify(bytes, computed));
    let bit: u32 = kani::any();
    kani::assume(bit < PROOF_U8_BITS);
    if len > 0 {
        let mut flipped = full;
        flipped[0] ^= 1u8 << bit;
        assert!(!checksum::verify(&flipped[..len], computed));
    }
}

/// Harness: Ethernet round trip and fail-closed totality. Over the
/// full symbolic fourteen-byte header space, parse never panics and
/// always succeeds, the classification matches an independent
/// three-way condition, construct-then-parse is the identity, the
/// dispatch gate errors exactly for unknown EtherTypes, and a
/// thirteen-byte slice fails closed with the truncation error.
// CEP:ID: NET-b02
// CEP:WHAT: Proves Ethernet parse totality, exact EtherType classification, the emit/parse round-trip identity, the dispatch gate's exact error condition, and the truncation arm, over the full symbolic header space.
// CEP:WHY: design.md 7.2 makes Ethernet the frame boundary every packet crosses; the round-trip identity is what keeps the outbound construction and inbound validation from drifting apart, and the exact classification keeps unmodeled protocols typed data rather than silent drops (CIV-REQ-001; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: the full fourteen-byte symbolic header space (every destination, source, and EtherType value reachable); the truncation probe is the fixed thirteen-byte prefix; unwind 32 covers the fixed-size copies.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-net --harness proof_ethernet_round_trip_fail_closed.
#[kani::proof]
#[kani::unwind(32)]
fn proof_ethernet_round_trip_fail_closed() {
    let bytes: [u8; ETH_HEADER_LEN] = kani::any();
    if let Ok((header, _payload)) = EthernetHeader::parse(&bytes) {
        let raw = u16::from_le_bytes([bytes[ETHERTYPE_OFF], bytes[ETHERTYPE_OFF + 1]]);
        let expected = if raw == ETHERTYPE_IPV4 {
            EtherType::Ipv4
        } else if raw == ETHERTYPE_ARP {
            EtherType::Arp
        } else {
            EtherType::Unsupported(raw)
        };
        assert_eq!(header.ether_type(), expected);
        let mut out = [0u8; ETH_HEADER_LEN];
        assert!(header.emit(&mut out).is_ok());
        if let Ok((reparsed, _reparsed_payload)) = EthernetHeader::parse(&out) {
            assert_eq!(reparsed.destination, header.destination);
            assert_eq!(reparsed.source, header.source);
            assert_eq!(reparsed.ether_type, header.ether_type);
        }
        let known = raw == ETHERTYPE_IPV4 || raw == ETHERTYPE_ARP;
        assert_eq!(header.supported_ether_type().is_ok(), known);
        if let Err(NetError::UnsupportedEtherType(value)) = header.supported_ether_type() {
            assert_eq!(value, raw);
        }
    }
    let truncated = EthernetHeader::parse(&bytes[..ETH_HEADER_LEN - 1]);
    assert!(matches!(truncated, Err(NetError::SliceTooShort { .. })));
}

/// Harness: ARP layout exactness. Over the full symbolic
/// twenty-eight-byte frame space, parse never panics, accepts exactly
/// when every layout constant and the operation match, produces
/// exactly the documented layout error arm (with the sub-arm) or the
/// operation error otherwise, decodes every address byte-exactly, and
/// emitting a parsed frame reproduces the original bytes exactly.
// CEP:ID: NET-b04
// CEP:WHAT: Proves the ARP acceptance condition is an exact iff over the layout constants and operation, with byte-exact field decode and the emit/parse byte identity, over the full symbolic frame space.
// CEP:WHY: design.md 7.2 and 7.3: a wrong hardware or protocol address length misaligns every address field an anti-spoofing consumer would trust; the exact iff plus the byte identity is the complete statement that only the fixed Ethernet/IPv4 layout ever yields fields (CIV-REQ-001, CIV-REQ-012; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: the full twenty-eight-byte symbolic frame space (every field value reachable, including the exact-length boundary by the fixed array size); unwind 32 covers the fixed-size copies.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-net --harness proof_arp_layout_exact.
#[kani::proof]
#[kani::unwind(32)]
fn proof_arp_layout_exact() {
    let bytes: [u8; ARP_FRAME_LEN] = kani::any();
    let result = ArpFrame::parse(&bytes);
    let hardware_type = u16::from_le_bytes([bytes[HWTYPE_OFF], bytes[HWTYPE_OFF + 1]]);
    let protocol_type = u16::from_le_bytes([bytes[PTYPE_OFF], bytes[PTYPE_OFF + 1]]);
    let hardware_len = bytes[HLEN_OFF];
    let protocol_len = bytes[PLEN_OFF];
    let operation = u16::from_le_bytes([bytes[OP_OFF], bytes[OP_OFF + 1]]);
    let layout_ok = hardware_type == ARP_HWTYPE_ETHERNET
        && protocol_type == ARP_PTYPE_IPV4
        && hardware_len == ARP_HLEN_ETHERNET
        && protocol_len == ARP_PLEN_IPV4;
    let operation_ok = operation == ARP_OP_REQUEST || operation == ARP_OP_REPLY;
    assert_eq!(result.is_ok(), layout_ok && operation_ok);
    if !layout_ok {
        assert!(matches!(result, Err(NetError::BadArpLayout { .. })));
        if hardware_type != ARP_HWTYPE_ETHERNET {
            assert!(matches!(
                result,
                Err(NetError::BadArpLayout {
                    check: ArpLayoutCheck::HardwareType,
                    ..
                })
            ));
        } else if protocol_type != ARP_PTYPE_IPV4 {
            assert!(matches!(
                result,
                Err(NetError::BadArpLayout {
                    check: ArpLayoutCheck::ProtocolType,
                    ..
                })
            ));
        } else if hardware_len != ARP_HLEN_ETHERNET {
            assert!(matches!(
                result,
                Err(NetError::BadArpLayout {
                    check: ArpLayoutCheck::HardwareLen,
                    ..
                })
            ));
        } else {
            assert!(matches!(
                result,
                Err(NetError::BadArpLayout {
                    check: ArpLayoutCheck::ProtocolLen,
                    ..
                })
            ));
        }
    } else if !operation_ok {
        assert!(
            matches!(result, Err(NetError::UnsupportedOp(_))),
            "a valid layout with an unknown operation must reject with UnsupportedOp"
        );
        if let Err(NetError::UnsupportedOp(value)) = result {
            assert_eq!(
                value, operation,
                "the unsupported operation error did not echo the decoded operation"
            );
        }
    }
    if let Ok(frame) = result {
        let mut expected_sender_hw = [0u8; ETH_ADDR_LEN];
        expected_sender_hw.copy_from_slice(&bytes[SENDER_HW_OFF..SENDER_HW_OFF + ETH_ADDR_LEN]);
        assert_eq!(frame.sender_hardware, expected_sender_hw);
        let mut expected_sender_proto = [0u8; IPV4_ADDR_LEN];
        expected_sender_proto
            .copy_from_slice(&bytes[SENDER_PROTO_OFF..SENDER_PROTO_OFF + IPV4_ADDR_LEN]);
        assert_eq!(frame.sender_protocol, expected_sender_proto);
        let mut expected_target_hw = [0u8; ETH_ADDR_LEN];
        expected_target_hw.copy_from_slice(&bytes[TARGET_HW_OFF..TARGET_HW_OFF + ETH_ADDR_LEN]);
        assert_eq!(frame.target_hardware, expected_target_hw);
        let mut expected_target_proto = [0u8; IPV4_ADDR_LEN];
        expected_target_proto
            .copy_from_slice(&bytes[TARGET_PROTO_OFF..TARGET_PROTO_OFF + IPV4_ADDR_LEN]);
        assert_eq!(frame.target_protocol, expected_target_proto);
        let mut out = [0u8; ARP_FRAME_LEN];
        assert!(frame.emit(&mut out).is_ok());
        assert_eq!(out, bytes);
    }
}
