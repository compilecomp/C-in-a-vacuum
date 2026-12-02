// CEP:FILE: source/kernel/civ-net/src/proofs_ipv4.rs
// CEP:WHAT: Kani bounded model-checking harnesses for the IPv4 datagram layer and its ICMP control message: IPv4 parse fail-closed exactness over the full symbolic twenty-byte header space (the checksum field pre-computed consistent by construction; the ChecksumMismatch arm unit-pinned instead) with the complete iff acceptance condition, exact error-arm precedence, and byte-exact decode, and the ICMP echo request-to-reply transform exactness over symbolic identifier, sequence, payload, and addresses (the reply re-parses on both layers, swaps the addresses exactly, preserves the payload byte-exactly, and both recomputed checksums fold to all-ones).
// CEP:WHY: design.md 7.2 and 7.3 make the IPv4 header the layer every datagram rides on and its length claims the classic truncation-trust vector, and the echo reply the outbound ICMP obligation whose exact source-destination swap is the anti-reflection property; CIV-REQ-014 requires end-to-end verification evidence and no-panic totality with exact iff acceptance conditions are mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source over the untrusted-packet adversary of threat model TM-1.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: the IPv4 harness spans the full symbolic twenty-byte space with the checksum field fixed consistent by construction through the crate's own compute (so the length and classification properties are isolated; the checksum-mismatch arm is unit-pinned, declared bound); the ICMP harness fixes well-formed request shapes with symbolic identifier, sequence, payload, and addresses over an eight-byte payload bound; per-harness unwind bounds are declared on every harness attribute.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-net --harness proof_<name> (central run at integration); entries in fragments/proofs.json; status per the proof registry.
// CEP:SECURITY: Harnesses model the threat model TM-1 adversary with kani::any over the packet byte spaces the codecs consume; the totality assertions are the panic-freedom half of the fail-closed contract and the iff assertions are the exact-classification half.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-net --harness proof_<name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: the full twenty-byte IPv4 header space (checksum pre-computed consistent by construction so the length and classification properties are isolated; the checksum-mismatch arm stays unit-pinned), and eight-byte symbolic echo payloads over fixed well-formed request shapes. IPv4 options beyond the twenty-byte frame, multi-message streams, and longer echo payloads are outside the model, mitigated by the adversarial unit matrix in tests/net_tests.rs and the runtime fail-closed gates.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the IPv4 datagram and ICMP echo codecs.
//!
//! Every harness runs against the same source the kernel ships; there
//! is no separate abstract model to drift out of sync. Bounds are
//! declared per harness and registered in the proof registry.

use crate::checksum;
use crate::error::NetError;
use crate::icmp::{build_echo_reply, EchoKind, IcmpEcho, ICMP_ECHO_CODE, ICMP_HEADER_LEN};
use crate::ipv4::{
    Ipv4Header, CHECKSUM_OFF, DST_ADDR_OFF, FLAGS_FRAG_OFF, FRAGMENT_OFFSET_MASK, IDENT_OFF,
    IHL_BYTES_PER_WORD, IHL_MASK, IPPROTO_ICMP, IPPROTO_UDP, IPV4_ADDR_LEN, IPV4_MIN_HEADER_LEN,
    IPV4_MIN_IHL, IPV4_VERSION, MORE_FRAGMENTS_FLAG, PROTOCOL_OFF, SRC_ADDR_OFF, TOTAL_LEN_OFF,
    TTL_OFF, VERSION_IHL_OFF, VERSION_IHL_SHIFT,
};

/// The IPv4 harness frame: exactly the option-free header.
const PROOF_IPV4_FRAME: usize = IPV4_MIN_HEADER_LEN;

/// The symbolic echo payload bound.
const PROOF_ECHO_PAYLOAD: usize = 8;

/// The whole echo message: header plus symbolic payload.
const PROOF_ECHO_MESSAGE_LEN: usize = ICMP_HEADER_LEN + PROOF_ECHO_PAYLOAD;

/// The whole echo exchange frame: IPv4 header plus message.
const PROOF_ECHO_FRAME_LEN: usize = IPV4_MIN_HEADER_LEN + PROOF_ECHO_MESSAGE_LEN;

/// A fixed request identification value.
const PROOF_IDENTIFICATION: u16 = 0x1234;

/// A fixed realistic request TTL.
const PROOF_TTL: u8 = 64;

/// Harness: IPv4 parse fail-closed exactness. Over the full symbolic
/// twenty-byte header space with the checksum field pre-computed
/// consistent by construction (declared bound), parse never panics,
/// accepts exactly when the version, IHL, total-length containment,
/// fragment, and protocol conditions hold, produces exactly the
/// documented error arm otherwise, and decodes every accepted field
/// byte-exactly.
// CEP:ID: NET-b03
// CEP:WHAT: Proves the IPv4 acceptance condition is an exact iff over version, IHL, length containment, fragmentation, and protocol, with byte-exact decode and the fixed error-arm precedence, over the symbolic header space.
// CEP:WHY: design.md 7.2 and 7.3: the IPv4 header is the layer every datagram rides on and its length claims are the classic truncation-trust vector; the exact iff is the strongest statement the model can make about what a hostile sender may inject without a field escaping validation (CIV-REQ-001, CIV-REQ-012; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: the full twenty-byte symbolic space with the checksum arm isolated (the field is fixed consistent by construction through the crate's own compute, so the ChecksumMismatch arm is unit-pinned instead of symbolic); unwind 64 covers the ten-pair checksum folds.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-net --harness proof_ipv4_parse_fail_closed.
#[kani::proof]
#[kani::unwind(64)]
fn proof_ipv4_parse_fail_closed() {
    let mut bytes: [u8; PROOF_IPV4_FRAME] = kani::any();
    bytes[CHECKSUM_OFF] = 0;
    bytes[CHECKSUM_OFF + 1] = 0;
    let consistent = checksum::compute(&bytes);
    let field = consistent.to_be_bytes();
    bytes[CHECKSUM_OFF] = field[0];
    bytes[CHECKSUM_OFF + 1] = field[1];
    let result = Ipv4Header::parse(&bytes);
    let version = bytes[VERSION_IHL_OFF] >> VERSION_IHL_SHIFT;
    let ihl = bytes[VERSION_IHL_OFF] & IHL_MASK;
    let header_len = ihl as usize * IHL_BYTES_PER_WORD;
    let total_length = u16::from_le_bytes([bytes[TOTAL_LEN_OFF], bytes[TOTAL_LEN_OFF + 1]]);
    let length_ok = (header_len..=PROOF_IPV4_FRAME).contains(&(total_length as usize));
    let flags_fragment = u16::from_le_bytes([bytes[FLAGS_FRAG_OFF], bytes[FLAGS_FRAG_OFF + 1]]);
    let fragmented =
        (flags_fragment & FRAGMENT_OFFSET_MASK) != 0 || (flags_fragment & MORE_FRAGMENTS_FLAG) != 0;
    let protocol = bytes[PROTOCOL_OFF];
    let protocol_ok = protocol == IPPROTO_ICMP || protocol == IPPROTO_UDP;
    let accept =
        version == IPV4_VERSION && ihl >= IPV4_MIN_IHL && length_ok && !fragmented && protocol_ok;
    assert_eq!(result.is_ok(), accept);
    if !accept {
        if version != IPV4_VERSION {
            assert!(matches!(result, Err(NetError::BadVersion(_))));
        } else if ihl < IPV4_MIN_IHL {
            assert!(matches!(result, Err(NetError::BadIhl(_))));
        } else if !length_ok {
            assert!(matches!(result, Err(NetError::BadTotalLength(_))));
        } else if fragmented {
            assert!(matches!(result, Err(NetError::Fragmented { .. })));
        } else {
            assert!(matches!(result, Err(NetError::UnsupportedProtocol(_))));
        }
    }
    if let Ok((header, payload)) = result {
        assert_eq!(header.total_length, total_length);
        assert_eq!(
            header.identification,
            u16::from_le_bytes([bytes[IDENT_OFF], bytes[IDENT_OFF + 1]])
        );
        assert_eq!(header.flags_fragment, flags_fragment);
        assert_eq!(header.ttl, bytes[TTL_OFF]);
        assert_eq!(header.protocol, protocol);
        let mut expected_source = [0u8; IPV4_ADDR_LEN];
        expected_source.copy_from_slice(&bytes[SRC_ADDR_OFF..SRC_ADDR_OFF + IPV4_ADDR_LEN]);
        assert_eq!(header.source, expected_source);
        let mut expected_destination = [0u8; IPV4_ADDR_LEN];
        expected_destination.copy_from_slice(&bytes[DST_ADDR_OFF..DST_ADDR_OFF + IPV4_ADDR_LEN]);
        assert_eq!(header.destination, expected_destination);
        assert_eq!(payload.len(), total_length as usize - header_len);
    }
}

/// Harness: ICMP echo transform exactness. Over symbolic identifier,
/// sequence, payload, and addresses on fixed well-formed request
/// shapes, the request round trip decodes exactly, the reply frame
/// re-parses on both layers, the transform swaps the two addresses
/// exactly, preserves the identifier and sequence and payload
/// byte-exactly, sets the reply type and code exactly, and both
/// recomputed checksums fold to all-ones (they verify).
// CEP:ID: NET-b05
// CEP:WHAT: Proves the echo request-to-reply transform swaps addresses exactly, preserves identifier, sequence, and payload, sets the reply type and code, and produces verifying checksums on both layers, over bounded symbolic echo messages.
// CEP:WHY: design.md 7.2 and 7.3: the echo reply is the outbound ICMP obligation and the exact swap is the anti-reflection property (a spoofed source reflects only to itself); the transform must be exact over the whole symbolic echo space, not on examples (CIV-REQ-001; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: an eight-byte symbolic payload, symbolic identifier, sequence, and IPv4 addresses, fixed well-formed request shapes (request type, zero code, composed option-free header with fixed identification and TTL); unwind 64 covers the checksum folds over the thirty-six-byte frame.
// CEP:COST: proof-time only; cfg(kani) excludes the harness from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-net --harness proof_icmp_echo_transform_exact.
#[kani::proof]
#[kani::unwind(64)]
fn proof_icmp_echo_transform_exact() {
    let identifier: u16 = kani::any();
    let sequence: u16 = kani::any();
    let payload: [u8; PROOF_ECHO_PAYLOAD] = kani::any();
    let source: [u8; IPV4_ADDR_LEN] = kani::any();
    let destination: [u8; IPV4_ADDR_LEN] = kani::any();
    let composed = Ipv4Header::compose(
        IPPROTO_ICMP,
        PROOF_IDENTIFICATION,
        PROOF_TTL,
        source,
        destination,
        PROOF_ECHO_MESSAGE_LEN,
    );
    assert!(composed.is_ok());
    if let Ok(request_header) = composed {
        let mut request_frame = [0u8; PROOF_ECHO_FRAME_LEN];
        assert!(request_header.emit_header(&mut request_frame).is_ok());
        let request_echo = IcmpEcho {
            kind: EchoKind::Request,
            code: ICMP_ECHO_CODE,
            checksum: 0,
            identifier,
            sequence,
        };
        assert!(request_echo
            .emit(&payload, &mut request_frame[IPV4_MIN_HEADER_LEN..])
            .is_ok());
        let request_pair = Ipv4Header::parse(&request_frame);
        assert!(request_pair.is_ok());
        if let Ok((request_ipv4, icmp_bytes)) = request_pair {
            let request_message_pair = IcmpEcho::parse(icmp_bytes);
            assert!(request_message_pair.is_ok());
            if let Ok((request_message, request_data)) = request_message_pair {
                assert!(matches!(request_message.kind, EchoKind::Request));
                assert_eq!(request_message.identifier, identifier);
                assert_eq!(request_message.sequence, sequence);
                assert_eq!(request_data, &payload[..]);
                let mut reply_frame = [0u8; PROOF_ECHO_FRAME_LEN];
                let reply = build_echo_reply(
                    &request_ipv4,
                    &request_message,
                    request_data,
                    &mut reply_frame,
                );
                assert!(reply.is_ok());
                if let Ok(reply_len) = reply {
                    assert_eq!(reply_len, PROOF_ECHO_FRAME_LEN);
                    let reply_pair = Ipv4Header::parse(&reply_frame);
                    assert!(reply_pair.is_ok());
                    if let Ok((reply_ipv4, reply_icmp)) = reply_pair {
                        assert_eq!(reply_ipv4.source, destination);
                        assert_eq!(reply_ipv4.destination, source);
                        assert_eq!(reply_ipv4.protocol, IPPROTO_ICMP);
                        let reply_message_pair = IcmpEcho::parse(reply_icmp);
                        assert!(reply_message_pair.is_ok());
                        if let Ok((reply_message, reply_data)) = reply_message_pair {
                            assert!(matches!(reply_message.kind, EchoKind::Reply));
                            assert_eq!(reply_message.code, ICMP_ECHO_CODE);
                            assert_eq!(reply_message.identifier, identifier);
                            assert_eq!(reply_message.sequence, sequence);
                            assert_eq!(reply_data, &payload[..]);
                            assert_eq!(checksum::fold(reply_icmp), checksum::ONES_WORD);
                            assert_eq!(
                                checksum::fold(&reply_frame[..IPV4_MIN_HEADER_LEN]),
                                checksum::ONES_WORD
                            );
                        }
                    }
                }
            }
        }
    }
}
