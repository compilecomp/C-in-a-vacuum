// CEP:FILE: source/kernel/civ-net/tests/net_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the network codec model: checksum known-answer vectors with corruption sensitivity; Ethernet truncation, classification, and the round trip; every ARP layout arm plus the operation arm with the emit identity; IPv4 version, IHL, and length-containment rejections; fragment refusal; checksum corruption with the exact outbound round trip; the ICMP echo request-to-reply transform with the non-echo and truncation arms; and UDP containment, the optional-zero checksum policy, pseudo-header verification, and corruption.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 7.2 and 7.3 make every inbound packet byte a validate-before-use obligation, so every error arm of the taxonomy must be observed before the kernel trusts a single decoded field (threat model TM-1: every packet byte is untrusted device or network input).
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target with the std prelude; all packet vectors are fixed-size stack arrays (no test-side allocation is exercised by the code under test, which is no_std and allocation-free).
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-net output.
// CEP:SECURITY: Scenarios model the threat model TM-1 adversary: truncated slices, hostile length claims, fragments, corrupted checksums, wrong ARP dialect layouts, unknown operations and protocols, and non-echo ICMP types.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-net checksum, EthernetHeader, ArpFrame, Ipv4Header, IcmpEcho, build_echo_reply, UdpDatagram, NetError taxonomy
// CEP:TEST-QUOTA: 10 scenarios per change; Kani bounded proofs per proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%); happy paths are embedded inside the acceptance scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-net output

//! Adversarial tests for the network packet codec and validation model.

use civ_net::arp::{
    ArpFrame, ArpOperation, ARP_FRAME_LEN, ARP_OP_REPLY, ARP_U16_FIELD, HLEN_OFF, HWTYPE_OFF,
    OP_OFF, PLEN_OFF, PTYPE_OFF,
};
use civ_net::checksum;
use civ_net::ethernet::{
    EtherType, EthernetHeader, ETHERTYPE_ARP, ETHERTYPE_BYTES, ETHERTYPE_OFF, ETH_HEADER_LEN,
};
use civ_net::icmp::{build_echo_reply, EchoKind, IcmpEcho, ICMP_ECHO_CODE, ICMP_HEADER_LEN};
use civ_net::ipv4::{
    Ipv4Header, CHECKSUM_OFF, DONT_FRAGMENT_FLAG, FLAGS_FRAG_OFF, IPPROTO_ICMP, IPPROTO_UDP,
    IPV4_ADDR_LEN, IPV4_MIN_HEADER_LEN, IPV4_MIN_IHL, IPV4_U16_FIELD, IPV4_VERSION,
    MORE_FRAGMENTS_FLAG, PROTOCOL_OFF, TOTAL_LEN_OFF, VERSION_IHL_OFF, VERSION_IHL_SHIFT,
};
use civ_net::udp::{UdpDatagram, UDP_HEADER_LEN};
use civ_net::{ArpLayoutCheck, NetError};

const RFC_DATA: [u8; 8] = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
const RFC_FOLD: u16 = 0xDDF2;
const RFC_COMPUTE: u16 = 0x220D;
const ODD_DATA: [u8; 3] = [0xAB, 0xCD, 0xEF];
const ODD_FOLD: u16 = 0x9ACE;
const ODD_COMPUTE: u16 = 0x6531;
const SINGLE_BYTE: [u8; 1] = [0x01];
const SINGLE_FOLD: u16 = 0x0100;
const EMPTY_DATA: [u8; 0] = [];
const EMPTY_COMPUTE: u16 = 0xFFFF;
const WRONG_STORED: u16 = 0x220C;
const FLIP_MASK: u8 = 0x01;

const ETH_DST: [u8; 6] = [0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA];
const ETH_SRC: [u8; 6] = [0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB];
const ETH_PAYLOAD_LEN: usize = 4;
const ETH_PAYLOAD: [u8; ETH_PAYLOAD_LEN] = [0xCA, 0xFE, 0xBA, 0xBE];
const ETH_TRUNCATED_LEN: usize = ETH_HEADER_LEN - 1;
const ETH_FRAME: [u8; ETH_HEADER_LEN + ETH_PAYLOAD_LEN] = [
    0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0x00, 0x08, 0xCA, 0xFE,
    0xBA, 0xBE,
];
const ETHERTYPE_IPV6: u16 = 0x86DD;

const ARP_SHA: [u8; 6] = [0x11, 0x11, 0x11, 0x11, 0x11, 0x11];
const ARP_SPA: [u8; IPV4_ADDR_LEN] = [0xC0, 0xA8, 0x00, 0x01];
const ARP_THA: [u8; 6] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
const ARP_TPA: [u8; IPV4_ADDR_LEN] = [0xC0, 0xA8, 0x00, 0x02];
const ARP_REQUEST_FRAME: [u8; ARP_FRAME_LEN] = [
    0x01, 0x00, 0x00, 0x08, 0x06, 0x04, 0x01, 0x00, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0xC0, 0xA8,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0xA8, 0x00, 0x02,
];
const ARP_TRUNCATED_LEN: usize = ARP_FRAME_LEN - 1;
const ARP_OVERLONG_LEN: usize = ARP_FRAME_LEN + 1;
const WRONG_HTYPE: u16 = 6;
const WRONG_PTYPE: u16 = 0x86DD;
const WRONG_HLEN: u8 = 7;
const WRONG_HLEN_VALUE: u16 = 7;
const WRONG_PLEN: u8 = 6;
const WRONG_PLEN_VALUE: u16 = 6;
const UNKNOWN_OP: u16 = 3;

const IPV4_SRC: [u8; IPV4_ADDR_LEN] = [0x0A, 0x00, 0x00, 0x01];
const IPV4_DST: [u8; IPV4_ADDR_LEN] = [0x0A, 0x00, 0x00, 0x02];
const IPV4_IDENT: u16 = 0x1234;
const IPV4_TTL: u8 = 64;
const IPV4_TOTAL_FIXED: u16 = IPV4_MIN_HEADER_LEN as u16;
const IPV4_BASE_BYTES: [u8; IPV4_MIN_HEADER_LEN] = [
    0x45, 0x00, 0x14, 0x00, 0x34, 0x12, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01,
    0x0A, 0x00, 0x00, 0x02,
];
const BAD_VERSION: u8 = 6;
const BAD_IHL: u8 = 4;
const TOTAL_BELOW_HEADER: u16 = 19;
const TOTAL_BEYOND_SLICE: u16 = 21;
const OFFSET_ONE_WORD: u16 = 1;
const UNMODELED_PROTOCOL: u8 = 99;
const IPV4_CORRUPT_MASK: u8 = 0xFF;
const IPV4_TEST_PAYLOAD_LEN: usize = 4;
const IPV4_TEST_PAYLOAD: [u8; IPV4_TEST_PAYLOAD_LEN] = [0xDE, 0xAD, 0xBE, 0xEF];
const IPV4_OUT_LEN: usize = IPV4_MIN_HEADER_LEN + IPV4_TEST_PAYLOAD_LEN;
const SHORT_PAYLOAD_LEN: usize = 3;

const ECHO_PAYLOAD_LEN: usize = 8;
const ECHO_PAYLOAD: [u8; ECHO_PAYLOAD_LEN] = [0xC0, 0xFF, 0xEE, 0x00, 0x01, 0x02, 0x03, 0x04];
const ECHO_IDENTIFIER: u16 = 0xBEEF;
const ECHO_SEQUENCE: u16 = 7;
const ECHO_FRAME_LEN: usize = IPV4_MIN_HEADER_LEN + ICMP_HEADER_LEN + ECHO_PAYLOAD_LEN;
const NON_ECHO_TYPE: u8 = 3;
const ICMP_TRUNCATED_LEN: usize = ICMP_HEADER_LEN - 1;
const NON_ECHO_FRAME: [u8; ICMP_HEADER_LEN] = [0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

const UDP_PAYLOAD_LEN: usize = 4;
const UDP_PAYLOAD: [u8; UDP_PAYLOAD_LEN] = [0xDE, 0xAD, 0xBE, 0xEF];
const UDP_FRAME_LEN: usize = UDP_HEADER_LEN + UDP_PAYLOAD_LEN;
const UDP_SRC_PORT: u16 = 0x44;
const UDP_DST_PORT: u16 = 0x200;
const UDP_SHORT_LENGTH: u16 = 7;
const UDP_OVERSIZED_LENGTH: u16 = 100;
const UDP_TRUNCATED_LEN: usize = 7;
const UDP_CORRUPT_MASK: u8 = 0xFF;
const UDP_ZERO_CHECKSUM_FRAME: [u8; UDP_FRAME_LEN] = [
    0x44, 0x00, 0x00, 0x02, 0x0C, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF,
];
const UDP_SHORT_LENGTH_FRAME: [u8; UDP_FRAME_LEN] = [
    0x44, 0x00, 0x00, 0x02, 0x07, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF,
];
const UDP_OVERSIZED_FRAME: [u8; UDP_FRAME_LEN] = [
    0x44, 0x00, 0x00, 0x02, 0x64, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF,
];

/// Builds the fixed well-formed UDP-carrying IPv4 header bytes with
/// the checksum fixed through the crate's own kernel.
// CEP:WHAT: Produces the well-formed IPv4 test header with a valid checksum.
// CEP:WHY: Every IPv4 rejection in the matrix is one mutated byte on a checksum-correct base, so each scenario isolates exactly one defect class; fixing through the crate's kernel keeps the fixture honest (standards 61.3).
// CEP:STATUS: complete
// CEP:FAILURE: none; the base is well-formed by construction.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(header); test-side only.
// CEP:EVIDENCE: every IPv4 scenario builds on this fixture.
fn base_ipv4_frame() -> [u8; IPV4_MIN_HEADER_LEN] {
    let mut frame = IPV4_BASE_BYTES;
    let checksum = !checksum::fold(&frame);
    frame[CHECKSUM_OFF..CHECKSUM_OFF + IPV4_U16_FIELD].copy_from_slice(&checksum.to_be_bytes());
    frame
}

/// Checksum known answers and corruption sensitivity: the RFC 1071
/// example vector, odd-length and single-byte padding, the empty
/// slice, the verify identity, and a one-bit or wrong-word
/// corruption breaking verification.
// CEP:ID: NET-a11
// CEP:WHAT: Pins the checksum kernel against independent known-answer vectors and proves single-bit corruption sensitivity.
// CEP:WHY: Every codec gate stands on the kernel; known answers (including the odd-length zero padding and the two-zeros corner) and corruption detection are the integrity contract (design.md 7.2; CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: a failing assertion fails the test run.
// CEP:ASSUMES: Host test target; fixed vectors.
// CEP:COST: O(1) per vector.
// CEP:EVIDENCE: cargo test -p civ-net test_checksum_fold_matches_reference_vectors.
#[test]
fn test_checksum_fold_matches_reference_vectors() {
    assert_eq!(checksum::fold(&RFC_DATA), RFC_FOLD);
    assert_eq!(checksum::compute(&RFC_DATA), RFC_COMPUTE);
    assert_eq!(checksum::fold(&ODD_DATA), ODD_FOLD);
    assert_eq!(checksum::compute(&ODD_DATA), ODD_COMPUTE);
    assert_eq!(checksum::fold(&SINGLE_BYTE), SINGLE_FOLD);
    assert_eq!(checksum::compute(&EMPTY_DATA), EMPTY_COMPUTE);
    assert!(checksum::verify(&RFC_DATA, RFC_COMPUTE));
    assert!(!checksum::verify(&RFC_DATA, WRONG_STORED));
    let mut corrupted = RFC_DATA;
    corrupted[0] ^= FLIP_MASK;
    assert!(!checksum::verify(&corrupted, RFC_COMPUTE));
    assert_eq!(
        checksum::ones_sum(checksum::ONES_WORD, 0),
        checksum::ONES_WORD
    );
}

/// Ethernet truncation: a thirteen-byte frame and the empty slice
/// fail closed with the exact needed/available lengths, the happy
/// path decodes every field, and an undersized emit buffer refuses
/// to write.
// CEP:ID: NET-a12
// CEP:WHAT: Drives the Ethernet SliceTooShort arm from both directions with exact diagnostics and the happy path embedded.
// CEP:WHY: The fixed-header length gate is the precondition for every field read; pinning the exact error payload keeps the truncation refusal observable (design.md 7.2; CIV-REQ-001; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: a failing assertion fails the test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-net test_ethernet_parse_rejects_truncated_frame.
#[test]
fn test_ethernet_parse_rejects_truncated_frame() {
    let err = EthernetHeader::parse(&ETH_FRAME[..ETH_TRUNCATED_LEN]).unwrap_err();
    assert_eq!(
        err,
        NetError::SliceTooShort {
            needed: ETH_HEADER_LEN,
            available: ETH_TRUNCATED_LEN,
        }
    );
    let empty = EthernetHeader::parse(&[]).unwrap_err();
    assert_eq!(
        empty,
        NetError::SliceTooShort {
            needed: ETH_HEADER_LEN,
            available: 0,
        }
    );
    let (header, payload) = EthernetHeader::parse(&ETH_FRAME).unwrap();
    assert_eq!(header.destination, ETH_DST);
    assert_eq!(header.source, ETH_SRC);
    assert_eq!(payload, &ETH_PAYLOAD[..]);
    let mut small = [0u8; ETH_TRUNCATED_LEN];
    assert!(matches!(
        header.emit(&mut small),
        Err(NetError::SliceTooShort { .. })
    ));
}

/// Ethernet classification and round trip: IPv4 and ARP classify and
/// dispatch, an unknown EtherType (IPv6) parses with the typed
/// Unsupported classification and fails the dispatch gate with the
/// exact typed error, and emit-then-parse is the identity.
// CEP:ID: NET-a13
// CEP:WHAT: Pins the total EtherType classification, the dispatch gate's UnsupportedEtherType arm, and the construct/parse round-trip identity.
// CEP:WHY: design.md 7.2: a structurally valid frame parses whatever it carries, and the dispatcher must fail closed exactly for the types no modeled consumer exists for (tickets CEP-143/CEP-144); the round trip keeps the two codec directions from drifting (CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: a failing assertion fails the test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-net test_ethernet_round_trip_classifies_exactly.
#[test]
fn test_ethernet_round_trip_classifies_exactly() {
    let (header, _) = EthernetHeader::parse(&ETH_FRAME).unwrap();
    assert_eq!(header.ether_type(), EtherType::Ipv4);
    assert!(header.supported_ether_type().is_ok());
    let mut out = [0u8; ETH_HEADER_LEN];
    header.emit(&mut out).unwrap();
    let (reparsed, _) = EthernetHeader::parse(&out).unwrap();
    assert_eq!(reparsed, header);
    let mut frame = ETH_FRAME;
    frame[ETHERTYPE_OFF..ETHERTYPE_OFF + ETHERTYPE_BYTES]
        .copy_from_slice(&ETHERTYPE_ARP.to_le_bytes());
    assert_eq!(
        EthernetHeader::parse(&frame).unwrap().0.ether_type(),
        EtherType::Arp
    );
    frame[ETHERTYPE_OFF..ETHERTYPE_OFF + ETHERTYPE_BYTES]
        .copy_from_slice(&ETHERTYPE_IPV6.to_le_bytes());
    let (unknown, _) = EthernetHeader::parse(&frame).unwrap();
    assert_eq!(unknown.ether_type(), EtherType::Unsupported(ETHERTYPE_IPV6));
    assert!(matches!(
        unknown.supported_ether_type(),
        Err(NetError::UnsupportedEtherType(ETHERTYPE_IPV6))
    ));
}

/// ARP layout rejection: a wrong hardware type, protocol type,
/// hardware length, and protocol length each fail closed with their
/// exact BadArpLayout arm, a short slice fails with SliceTooShort,
/// an overlong slice fails with the frame-length arm, and the happy
/// path decodes every field and re-emits the original bytes.
// CEP:ID: NET-a14
// CEP:WHY: design.md 7.2 and 7.3: a wrong address length misaligns every field an anti-spoofing consumer would trust; every layout arm must be observed before a decoded address is believed (CIV-REQ-012; threat model TM-1).
// CEP:WHAT: Drives every BadArpLayout sub-arm, both frame-length arms, and the byte-exact decode plus emit identity.
// CEP:STATUS: complete
// CEP:FAILURE: a failing assertion fails the test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-net test_arp_parse_rejects_wrong_layout.
#[test]
fn test_arp_parse_rejects_wrong_layout() {
    let mut frame = ARP_REQUEST_FRAME;
    frame[HLEN_OFF] = WRONG_HLEN;
    assert!(matches!(
        ArpFrame::parse(&frame),
        Err(NetError::BadArpLayout {
            check: ArpLayoutCheck::HardwareLen,
            value: WRONG_HLEN_VALUE,
        })
    ));
    frame = ARP_REQUEST_FRAME;
    frame[PLEN_OFF] = WRONG_PLEN;
    assert!(matches!(
        ArpFrame::parse(&frame),
        Err(NetError::BadArpLayout {
            check: ArpLayoutCheck::ProtocolLen,
            value: WRONG_PLEN_VALUE,
        })
    ));
    frame = ARP_REQUEST_FRAME;
    frame[HWTYPE_OFF..HWTYPE_OFF + ARP_U16_FIELD].copy_from_slice(&WRONG_HTYPE.to_le_bytes());
    assert!(matches!(
        ArpFrame::parse(&frame),
        Err(NetError::BadArpLayout {
            check: ArpLayoutCheck::HardwareType,
            value: WRONG_HTYPE,
        })
    ));
    frame = ARP_REQUEST_FRAME;
    frame[PTYPE_OFF..PTYPE_OFF + ARP_U16_FIELD].copy_from_slice(&WRONG_PTYPE.to_le_bytes());
    assert!(matches!(
        ArpFrame::parse(&frame),
        Err(NetError::BadArpLayout {
            check: ArpLayoutCheck::ProtocolType,
            value: WRONG_PTYPE,
        })
    ));
    assert!(matches!(
        ArpFrame::parse(&ARP_REQUEST_FRAME[..ARP_TRUNCATED_LEN]),
        Err(NetError::SliceTooShort { .. })
    ));
    let mut overlong = [0u8; ARP_OVERLONG_LEN];
    overlong[..ARP_FRAME_LEN].copy_from_slice(&ARP_REQUEST_FRAME);
    assert!(matches!(
        ArpFrame::parse(&overlong),
        Err(NetError::BadArpLayout {
            check: ArpLayoutCheck::FrameLength,
            ..
        })
    ));
    let parsed = ArpFrame::parse(&ARP_REQUEST_FRAME).unwrap();
    assert_eq!(parsed.operation, ArpOperation::Request);
    assert_eq!(parsed.sender_hardware, ARP_SHA);
    assert_eq!(parsed.sender_protocol, ARP_SPA);
    assert_eq!(parsed.target_hardware, ARP_THA);
    assert_eq!(parsed.target_protocol, ARP_TPA);
    let mut out = [0u8; ARP_FRAME_LEN];
    parsed.emit(&mut out).unwrap();
    assert_eq!(out, ARP_REQUEST_FRAME);
}

/// ARP operation classification: an unknown operation fails closed
/// with the exact UnsupportedOp arm, and the reply operation parses,
/// classifies, and re-emits byte-exactly.
// CEP:ID: NET-a15
// CEP:WHAT: Drives the UnsupportedOp arm and the reply-direction round trip.
// CEP:WHY: design.md 7.2: request and reply are the only operations the modeled dialect consumes; the typed refusal keeps probe and announcement frames from being interpreted as resolution traffic (CIV-REQ-012; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: a failing assertion fails the test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-net test_arp_parse_rejects_unknown_operation.
#[test]
fn test_arp_parse_rejects_unknown_operation() {
    let mut frame = ARP_REQUEST_FRAME;
    frame[OP_OFF..OP_OFF + ARP_U16_FIELD].copy_from_slice(&UNKNOWN_OP.to_le_bytes());
    assert!(matches!(
        ArpFrame::parse(&frame),
        Err(NetError::UnsupportedOp(UNKNOWN_OP))
    ));
    frame = ARP_REQUEST_FRAME;
    frame[OP_OFF..OP_OFF + ARP_U16_FIELD].copy_from_slice(&ARP_OP_REPLY.to_le_bytes());
    let parsed = ArpFrame::parse(&frame).unwrap();
    assert_eq!(parsed.operation, ArpOperation::Reply);
    let mut out = [0u8; ARP_FRAME_LEN];
    parsed.emit(&mut out).unwrap();
    assert_eq!(out, frame);
}

/// IPv4 header-field rejection: a wrong version, an IHL below five,
/// a total length below the header, and a total length beyond the
/// slice each fail closed with their exact arm; the happy path
/// decodes the certified fields.
// CEP:ID: NET-a16
// CEP:WHAT: Drives the BadVersion, BadIhl, and both containment directions of BadTotalLength with the happy path embedded.
// CEP:WHY: design.md 7.2 and 7.3: the version, IHL, and length claims are the first three gates every datagram passes; the containment directions are the no-truncation-trust policy (CIV-REQ-012; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: a failing assertion fails the test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-net test_ipv4_parse_rejects_version_ihl_length.
#[test]
fn test_ipv4_parse_rejects_version_ihl_length() {
    let mut frame = base_ipv4_frame();
    frame[VERSION_IHL_OFF] = (BAD_VERSION << VERSION_IHL_SHIFT) | IPV4_MIN_IHL;
    assert!(matches!(
        Ipv4Header::parse(&frame),
        Err(NetError::BadVersion(BAD_VERSION))
    ));
    frame = base_ipv4_frame();
    frame[VERSION_IHL_OFF] = (IPV4_VERSION << VERSION_IHL_SHIFT) | BAD_IHL;
    assert!(matches!(
        Ipv4Header::parse(&frame),
        Err(NetError::BadIhl(BAD_IHL))
    ));
    frame = base_ipv4_frame();
    frame[TOTAL_LEN_OFF..TOTAL_LEN_OFF + IPV4_U16_FIELD]
        .copy_from_slice(&TOTAL_BELOW_HEADER.to_le_bytes());
    assert!(matches!(
        Ipv4Header::parse(&frame),
        Err(NetError::BadTotalLength(TOTAL_BELOW_HEADER))
    ));
    frame = base_ipv4_frame();
    frame[TOTAL_LEN_OFF..TOTAL_LEN_OFF + IPV4_U16_FIELD]
        .copy_from_slice(&TOTAL_BEYOND_SLICE.to_le_bytes());
    assert!(matches!(
        Ipv4Header::parse(&frame),
        Err(NetError::BadTotalLength(TOTAL_BEYOND_SLICE))
    ));
    let frame = base_ipv4_frame();
    let (header, payload) = Ipv4Header::parse(&frame).unwrap();
    assert_eq!(header.total_length, IPV4_TOTAL_FIXED);
    assert_eq!(header.identification, IPV4_IDENT);
    assert_eq!(header.ttl, IPV4_TTL);
    assert_eq!(header.protocol, IPPROTO_UDP);
    assert_eq!(payload.len(), 0);
}

/// IPv4 fragment refusal: the more-fragments flag and a nonzero
/// fragment offset each fail closed with the exact Fragmented arm,
/// and the don't-fragment flag alone is accepted.
// CEP:ID: NET-a17
// CEP:WHAT: Drives both directions of the Fragmented refusal with the DF-only happy path embedded.
// CEP:WHY: design.md 7.2: reassembly is out of model (ticket CEP-143), so every fragment shape must be refused with the typed error that names the offset and flag (CIV-REQ-001; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: a failing assertion fails the test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-net test_ipv4_parse_rejects_fragments.
#[test]
fn test_ipv4_parse_rejects_fragments() {
    let mut frame = base_ipv4_frame();
    frame[FLAGS_FRAG_OFF..FLAGS_FRAG_OFF + IPV4_U16_FIELD]
        .copy_from_slice(&MORE_FRAGMENTS_FLAG.to_le_bytes());
    assert!(matches!(
        Ipv4Header::parse(&frame),
        Err(NetError::Fragmented {
            offset: 0,
            more_fragments: true,
        })
    ));
    frame = base_ipv4_frame();
    frame[FLAGS_FRAG_OFF..FLAGS_FRAG_OFF + IPV4_U16_FIELD]
        .copy_from_slice(&OFFSET_ONE_WORD.to_le_bytes());
    assert!(matches!(
        Ipv4Header::parse(&frame),
        Err(NetError::Fragmented {
            offset: OFFSET_ONE_WORD,
            more_fragments: false,
        })
    ));
    frame = IPV4_BASE_BYTES;
    frame[FLAGS_FRAG_OFF..FLAGS_FRAG_OFF + IPV4_U16_FIELD]
        .copy_from_slice(&DONT_FRAGMENT_FLAG.to_le_bytes());
    let checksum = !checksum::fold(&frame);
    frame[CHECKSUM_OFF..CHECKSUM_OFF + IPV4_U16_FIELD].copy_from_slice(&checksum.to_be_bytes());
    let (header, _) = Ipv4Header::parse(&frame).unwrap();
    assert_eq!(header.flags_fragment, DONT_FRAGMENT_FLAG);
}

/// IPv4 checksum and outbound construction: a corrupted checksum
/// field fails closed with ChecksumMismatch, an unmodeled protocol
/// is refused on both parse and compose, the compose-emit-parse round
/// trip is exact, and emitting a payload inconsistent with the
/// total-length field refuses to write.
// CEP:ID: NET-a18
// CEP:WHAT: Drives the ChecksumMismatch and UnsupportedProtocol arms and pins the exact outbound round trip with its length-consistency refusal.
// CEP:WHY: design.md 7.2: the header checksum is the inbound integrity gate and the exact computed checksum is the outbound obligation; both directions must be pinned together so they cannot drift (CIV-REQ-001; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: a failing assertion fails the test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(header plus payload).
// CEP:EVIDENCE: cargo test -p civ-net test_ipv4_checksum_rejects_corruption.
#[test]
fn test_ipv4_checksum_rejects_corruption() {
    let mut corrupted = base_ipv4_frame();
    corrupted[CHECKSUM_OFF] ^= IPV4_CORRUPT_MASK;
    assert!(matches!(
        Ipv4Header::parse(&corrupted),
        Err(NetError::ChecksumMismatch { .. })
    ));
    let mut unmodeled = base_ipv4_frame();
    unmodeled[PROTOCOL_OFF] = UNMODELED_PROTOCOL;
    assert!(matches!(
        Ipv4Header::parse(&unmodeled),
        Err(NetError::UnsupportedProtocol(UNMODELED_PROTOCOL))
    ));
    assert!(matches!(
        Ipv4Header::compose(
            UNMODELED_PROTOCOL,
            IPV4_IDENT,
            IPV4_TTL,
            IPV4_SRC,
            IPV4_DST,
            UDP_PAYLOAD_LEN,
        ),
        Err(NetError::UnsupportedProtocol(UNMODELED_PROTOCOL))
    ));
    let header = Ipv4Header::compose(
        IPPROTO_UDP,
        IPV4_IDENT,
        IPV4_TTL,
        IPV4_SRC,
        IPV4_DST,
        UDP_PAYLOAD_LEN,
    )
    .unwrap();
    let mut out = [0u8; IPV4_OUT_LEN];
    let written = header.emit(&IPV4_TEST_PAYLOAD, &mut out).unwrap();
    assert_eq!(written, IPV4_OUT_LEN);
    let (reparsed, payload) = Ipv4Header::parse(&out).unwrap();
    assert_eq!(reparsed.source, IPV4_SRC);
    assert_eq!(reparsed.destination, IPV4_DST);
    assert_eq!(payload, &IPV4_TEST_PAYLOAD[..]);
    assert!(matches!(
        reparsed.emit(&IPV4_TEST_PAYLOAD[..SHORT_PAYLOAD_LEN], &mut out),
        Err(NetError::BadTotalLength(_))
    ));
}

/// The ICMP echo exchange (the middle scenario): a composed request
/// round trips through both parses, the reply transform swaps the
/// addresses, preserves the identifier, sequence, and payload, sets
/// the reply type and code, and produces verifying checksums on both
/// layers; a non-echo type and a truncated message fail closed.
// CEP:ID: NET-a19
// CEP:WHAT: Pins the end-to-end echo request-to-reply exchange exactly and drives the UnsupportedType and truncation arms.
// CEP:WHY: design.md 7.2 and 7.3: the echo reply is the outbound ICMP obligation and the exact swap is the anti-reflection property; the exchange test is the one scenario that exercises both codec directions and both checksum layers together (CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: a failing assertion fails the test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(frame).
// CEP:EVIDENCE: cargo test -p civ-net test_icmp_echo_reply_transform_exact.
#[test]
fn test_icmp_echo_reply_transform_exact() {
    let request_header = Ipv4Header::compose(
        IPPROTO_ICMP,
        IPV4_IDENT,
        IPV4_TTL,
        IPV4_SRC,
        IPV4_DST,
        ICMP_HEADER_LEN + ECHO_PAYLOAD_LEN,
    )
    .unwrap();
    let mut request_frame = [0u8; ECHO_FRAME_LEN];
    request_header.emit_header(&mut request_frame).unwrap();
    let request_echo = IcmpEcho {
        kind: EchoKind::Request,
        code: ICMP_ECHO_CODE,
        checksum: 0,
        identifier: ECHO_IDENTIFIER,
        sequence: ECHO_SEQUENCE,
    };
    request_echo
        .emit(&ECHO_PAYLOAD, &mut request_frame[IPV4_MIN_HEADER_LEN..])
        .unwrap();
    let (request_ipv4, icmp_bytes) = Ipv4Header::parse(&request_frame).unwrap();
    let (request_message, request_data) = IcmpEcho::parse(icmp_bytes).unwrap();
    assert_eq!(request_data, &ECHO_PAYLOAD[..]);
    let mut reply_frame = [0u8; ECHO_FRAME_LEN];
    let reply_len = build_echo_reply(
        &request_ipv4,
        &request_message,
        request_data,
        &mut reply_frame,
    )
    .unwrap();
    assert_eq!(reply_len, ECHO_FRAME_LEN);
    let (reply_ipv4, reply_icmp) = Ipv4Header::parse(&reply_frame).unwrap();
    assert_eq!(reply_ipv4.source, IPV4_DST);
    assert_eq!(reply_ipv4.destination, IPV4_SRC);
    let (reply_message, reply_data) = IcmpEcho::parse(reply_icmp).unwrap();
    assert_eq!(reply_message.kind, EchoKind::Reply);
    assert_eq!(reply_message.code, ICMP_ECHO_CODE);
    assert_eq!(reply_message.identifier, ECHO_IDENTIFIER);
    assert_eq!(reply_message.sequence, ECHO_SEQUENCE);
    assert_eq!(reply_data, &ECHO_PAYLOAD[..]);
    assert!(matches!(
        IcmpEcho::parse(&NON_ECHO_FRAME),
        Err(NetError::UnsupportedType(NON_ECHO_TYPE))
    ));
    assert!(matches!(
        IcmpEcho::parse(&NON_ECHO_FRAME[..ICMP_TRUNCATED_LEN]),
        Err(NetError::SliceTooShort { .. })
    ));
}

/// UDP containment, the optional-zero policy, and the pseudo-header
/// checksum: a declared length below the header minimum and beyond
/// the slice fail closed with the exact arm, a truncated slice fails
/// with SliceTooShort, a zero checksum parses but is reported absent
/// and never verifies, the compose round trip verifies through the
/// pseudo-header, and a corrupted payload byte breaks verification.
// CEP:ID: NET-a20
// CEP:WHAT: Drives both BadUdpLength arms, the truncation arm, the absent-checksum policy, the compose-verify round trip, and corruption detection.
// CEP:WHY: design.md 7.2: the UDP length claim and checksum policy are the transport's containment and integrity surface; the pseudo-header path covers the addresses, so address spoofing with a computed checksum fails (CIV-REQ-012; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: a failing assertion fails the test run.
// CEP:ASSUMES: Host test target.
// CEP:COST: O(datagram).
// CEP:EVIDENCE: cargo test -p civ-net test_udp_containment_and_pseudo_checksum.
#[test]
fn test_udp_containment_and_pseudo_checksum() {
    assert!(matches!(
        UdpDatagram::parse(&UDP_SHORT_LENGTH_FRAME),
        Err(NetError::BadUdpLength {
            declared: UDP_SHORT_LENGTH,
            ..
        })
    ));
    assert!(matches!(
        UdpDatagram::parse(&UDP_OVERSIZED_FRAME),
        Err(NetError::BadUdpLength {
            declared: UDP_OVERSIZED_LENGTH,
            ..
        })
    ));
    assert!(matches!(
        UdpDatagram::parse(&UDP_SHORT_LENGTH_FRAME[..UDP_TRUNCATED_LEN]),
        Err(NetError::SliceTooShort { .. })
    ));
    let (absent, payload) = UdpDatagram::parse(&UDP_ZERO_CHECKSUM_FRAME).unwrap();
    assert!(!absent.checksum_present());
    assert!(!absent.checksum_valid(IPV4_SRC, IPV4_DST, &UDP_ZERO_CHECKSUM_FRAME));
    assert_eq!(payload, &UDP_PAYLOAD[..]);
    let mut out = [0u8; UDP_FRAME_LEN];
    let written = UdpDatagram::compose(
        IPV4_SRC,
        IPV4_DST,
        UDP_SRC_PORT,
        UDP_DST_PORT,
        &UDP_PAYLOAD,
        &mut out,
    )
    .unwrap();
    assert_eq!(written, UDP_FRAME_LEN);
    let (composed, composed_payload) = UdpDatagram::parse(&out).unwrap();
    assert!(composed.checksum_present());
    assert!(composed.checksum_valid(IPV4_SRC, IPV4_DST, &out));
    assert_eq!(composed_payload, &UDP_PAYLOAD[..]);
    out[UDP_HEADER_LEN] ^= UDP_CORRUPT_MASK;
    let (corrupted, _) = UdpDatagram::parse(&out).unwrap();
    assert!(!corrupted.checksum_valid(IPV4_SRC, IPV4_DST, &out));
}
