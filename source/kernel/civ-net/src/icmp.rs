// CEP:FILE: source/kernel/civ-net/src/icmp.rs
// CEP:WHAT: The ICMP echo codec: the echo request and reply type classification with the typed Unsupported rejection for non-echo types, the whole-message one's-complement checksum gate, the identifier and sequence fields, the emit direction with a freshly computed exact checksum, and the request-to-reply transform (addresses swapped, type and code set to the echo-reply values, identifier and sequence preserved, both checksums recomputed).
// CEP:WHY: design.md 7.2 lists ICMP as a protocol-stack component and the echo exchange as its most basic liveness surface: a hostile or buggy sender can deliver any message type with any bytes, so the codec must classify the type before the message is treated as echo material and verify the whole-message checksum before any field is trusted (CIV-REQ-001, CIV-REQ-002, CIV-REQ-012; threat model TM-1: every message byte is untrusted).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: parse fails closed in a fixed order: SliceTooShort (below the eight-byte echo header), UnsupportedType (type outside echo request and reply), ChecksumMismatch (the folded message sum is not all-ones); emit fails closed with SliceTooShort for undersized buffers and writes nothing on failure; build_echo_reply propagates the emit failures and additionally refuses totals above the u16 ceiling with BadTotalLength; no panic path exists over arbitrary bytes.
// CEP:ASSUMES: Echo only (request type eight, reply type zero; other types fail closed as UnsupportedType and belong to future increments); the identifier and sequence value fields are little-endian and the checksum field is big-endian in the checksum module's word order (crate byte-order declaration); the checksum covers the whole message (header plus payload) as handed to parse; a nonzero code on an inbound echo is preserved as data (the model emits the zero code on the reply path, documented); the reply transform preserves every request header field except the swapped addresses and the recomputed length and checksums (TTL policy is the forwarding layer's concern, tickets CEP-143 and CEP-144).
// CEP:COST: O(message length) per parse and emit (the checksum fold dominates); build_echo_reply is O(header plus message) with two fold passes; constant memory, no allocation.
// CEP:EVIDENCE: type, truncation, and checksum arms plus the exact reply transform asserted in test_icmp_echo_reply_transform_exact (tests/net_tests.rs); Kani harness proof_icmp_echo_transform_exact (NET-b05) proves the transform preserves identifier and sequence byte-exactly, sets type and code exactly, swaps the addresses exactly, and produces checksums that verify, over bounded symbolic echo messages.
// CEP:SECURITY: ICMP echo is a classic reflection and spoofing surface (design.md 7.3): the reply is built only from a checksum-verified request (never from unverified bytes), the swap is exact, and the rate-limiting and policy controls that stop reflection abuse are the ticket CEP-145 consumer; all reads happen after the length gate (threat model TM-1).
//! The ICMP echo codec and the request-to-reply transform.

use crate::checksum;
use crate::error::NetError;
use crate::ipv4::{
    Ipv4Header, IPPROTO_ICMP, IPV4_MIN_HEADER_LEN, IPV4_TOTAL_LENGTH_CEILING, IPV4_U16_FIELD,
};

/// The fixed ICMP echo header length.
pub const ICMP_HEADER_LEN: usize = 8;

/// The message type for an echo request.
pub const ICMP_TYPE_ECHO_REQUEST: u8 = 8;

/// The message type for an echo reply.
pub const ICMP_TYPE_ECHO_REPLY: u8 = 0;

/// The code every conformant echo message carries.
pub const ICMP_ECHO_CODE: u8 = 0;

/// Offset of the message type.
pub const TYPE_OFF: usize = 0;

/// Offset of the code.
pub const CODE_OFF: usize = 1;

/// Offset of the checksum field.
pub const CHECKSUM_OFF: usize = 2;

/// Offset of the identifier field.
pub const IDENTIFIER_OFF: usize = 4;

/// Offset of the sequence field.
pub const SEQUENCE_OFF: usize = 6;

/// The echo classification of a parsed message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EchoKind {
    /// An echo request (type eight).
    Request,
    /// An echo reply (type zero).
    Reply,
}

/// A parsed ICMP echo message header.
///
/// The `checksum` member holds the field as decoded (diagnostic on
/// the inbound path; the emit direction always recomputes). The
/// payload behind the header is returned by [`IcmpEcho::parse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IcmpEcho {
    /// The echo classification.
    pub kind: EchoKind,
    /// The code byte as received (echo carries zero; a nonzero value
    /// is preserved as data and not echoed on the reply path).
    pub code: u8,
    /// The checksum field as decoded.
    pub checksum: u16,
    /// The echo identifier.
    pub identifier: u16,
    /// The echo sequence number.
    pub sequence: u16,
}

impl IcmpEcho {
    /// Parses an ICMP echo message from `message`.
    ///
    /// Returns the echo header and the message payload. The gate
    /// order is fixed: length, type classification, whole-message
    /// checksum. The checksum covers exactly the slice handed over
    /// (header plus payload), which is the ICMP contract.
    // CEP:ID: NET-a07
    // CEP:WHAT: Parses the ICMP echo header through the length, type, and whole-message checksum gates, returning the header and payload.
    // CEP:WHY: design.md 7.2: ICMP messages arrive as untrusted bytes and the echo exchange must not interpret non-echo types or unverified checksums; classifying before checksum verification and verifying over the whole message is the exact RFC-shaped gate order (CIV-REQ-001, CIV-REQ-012; threat model TM-1).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err in the documented fixed order (SliceTooShort, UnsupportedType, ChecksumMismatch); no input panics and nothing is returned on any rejection.
    // CEP:ASSUMES: The caller hands the exact ICMP message (the IPv4 datagram payload); the checksum field is big-endian in the checksum word order and identifier and sequence are little-endian (crate byte-order declaration).
    // CEP:COST: O(message length): one fold pass plus one field decode per gate before it.
    // CEP:EVIDENCE: type and truncation arms in test_icmp_echo_reply_transform_exact; checksum corruption in the same test via the request path; harness NET-b05 parses both request and reply symbolically.
    // CEP:SECURITY: All reads happen after the length gate (threat model TM-1); a corrupted message never yields echo fields the reply transform could reflect.
    pub fn parse(message: &[u8]) -> Result<(IcmpEcho, &[u8]), NetError> {
        if message.len() < ICMP_HEADER_LEN {
            return Err(NetError::SliceTooShort {
                needed: ICMP_HEADER_LEN,
                available: message.len(),
            });
        }
        let message_type = message[TYPE_OFF];
        let kind = if message_type == ICMP_TYPE_ECHO_REQUEST {
            EchoKind::Request
        } else if message_type == ICMP_TYPE_ECHO_REPLY {
            EchoKind::Reply
        } else {
            return Err(NetError::UnsupportedType(message_type));
        };
        let carried = checksum::fold(message);
        if carried != checksum::ONES_WORD {
            let stored = u16::from_be_bytes([message[CHECKSUM_OFF], message[CHECKSUM_OFF + 1]]);
            return Err(NetError::ChecksumMismatch { stored, carried });
        }
        let echo = IcmpEcho {
            kind,
            code: message[CODE_OFF],
            checksum: u16::from_be_bytes([message[CHECKSUM_OFF], message[CHECKSUM_OFF + 1]]),
            identifier: u16::from_le_bytes([message[IDENTIFIER_OFF], message[IDENTIFIER_OFF + 1]]),
            sequence: u16::from_le_bytes([message[SEQUENCE_OFF], message[SEQUENCE_OFF + 1]]),
        };
        Ok((echo, &message[ICMP_HEADER_LEN..]))
    }

    /// Writes the echo message (header plus `payload`) into `out`
    /// with a freshly computed exact checksum, returning the bytes
    /// written.
    // CEP:ID: NET-a08
    // CEP:WHAT: Emits the ICMP echo message with an exact freshly folded whole-message checksum into a caller buffer.
    // CEP:WHY: design.md 7.2 requires exact outbound construction for both echo directions; computing through the same kernel the parse gate verifies keeps emit-then-parse provably consistent (CIV-REQ-001).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(SliceTooShort) when the buffer cannot hold header plus payload; nothing is written on failure.
    // CEP:ASSUMES: The checksum field is big-endian in the checksum word order, identifier and sequence little-endian (crate byte-order declaration); the struct's inbound checksum member is ignored here by design.
    // CEP:COST: O(message length): one fold pass plus fixed writes and one payload copy.
    // CEP:EVIDENCE: emit-then-parse round trips in the echo test; harness NET-b05 emits the request and the reply symbolically.
    // CEP:SECURITY: Output buffer is kernel-owned caller memory; the capacity gate precedes every write (CIV-REQ-012).
    pub fn emit(&self, payload: &[u8], out: &mut [u8]) -> Result<usize, NetError> {
        let total = ICMP_HEADER_LEN + payload.len();
        if out.len() < total {
            return Err(NetError::SliceTooShort {
                needed: total,
                available: out.len(),
            });
        }
        let message_type = match self.kind {
            EchoKind::Request => ICMP_TYPE_ECHO_REQUEST,
            EchoKind::Reply => ICMP_TYPE_ECHO_REPLY,
        };
        out[TYPE_OFF] = message_type;
        out[CODE_OFF] = self.code;
        out[CHECKSUM_OFF] = 0;
        out[CHECKSUM_OFF + 1] = 0;
        out[IDENTIFIER_OFF..IDENTIFIER_OFF + IPV4_U16_FIELD]
            .copy_from_slice(&self.identifier.to_le_bytes());
        out[SEQUENCE_OFF..SEQUENCE_OFF + IPV4_U16_FIELD]
            .copy_from_slice(&self.sequence.to_le_bytes());
        out[ICMP_HEADER_LEN..total].copy_from_slice(payload);
        let checksum_value = !checksum::fold(&out[..total]);
        out[CHECKSUM_OFF..CHECKSUM_OFF + IPV4_U16_FIELD]
            .copy_from_slice(&checksum_value.to_be_bytes());
        Ok(total)
    }
}

/// Builds the echo reply for a verified request: the reply IPv4 header
/// (addresses swapped, protocol ICMP, length recomputed, checksum
/// recomputed) followed by the echo reply message (type zero, code
/// zero, identifier and sequence preserved, payload copied
/// byte-exact, checksum recomputed).
///
/// Every other request header field is preserved as received; the
/// responder's TTL policy is the forwarding layer's concern, not the
/// codec's (documented model choice). The reply is written into `out`
/// and the total byte count is returned.
// CEP:ID: NET-a09
// CEP:WHAT: Transforms a verified echo request into its exact reply frame (swapped addresses, echo-reply type and code, preserved identifier and sequence and payload, recomputed checksums).
// CEP:WHY: design.md 7.2 makes the echo reply the ICMP increment's outbound obligation and design.md 7.3 makes the exact swap the anti-reflection property worth proving: the reply addresses come only from the verified request's fields, so a spoofed source reflects only to itself and nothing is invented (CIV-REQ-001; threat model TM-1).
// CEP:STATUS: complete
// CEP:FAILURE: Err(BadTotalLength) when the reply exceeds the u16 ceiling; Err(SliceTooShort) when out cannot hold the reply; both propagate from the two emit gates and nothing is partially returned.
// CEP:ASSUMES: The request header and echo message come from successful parses (both checksums already verified); the request was already refused as a fragment, so the preserved flags word is legal; the reply is option-free (the outbound form).
// CEP:COST: O(reply size): one header fold, one message fold, one payload copy.
// CEP:EVIDENCE: the exact swap, preservation, and recomputation assertions in test_icmp_echo_reply_transform_exact; harness NET-b05 proves the same over bounded symbolic echo requests.
// CEP:SECURITY: The transform is the reflection surface's chokepoint: it never reads unverified bytes, never invents addresses, and its output is exactly the verified request mirrored (threat model TM-1; CIV-REQ-012).
pub fn build_echo_reply(
    request: &Ipv4Header,
    request_echo: &IcmpEcho,
    request_payload: &[u8],
    out: &mut [u8],
) -> Result<usize, NetError> {
    let message_len = ICMP_HEADER_LEN + request_payload.len();
    let total = IPV4_MIN_HEADER_LEN + message_len;
    if total > IPV4_TOTAL_LENGTH_CEILING as usize {
        return Err(NetError::BadTotalLength(IPV4_TOTAL_LENGTH_CEILING));
    }
    let reply_header = Ipv4Header {
        dscp_ecn: request.dscp_ecn,
        total_length: total as u16,
        identification: request.identification,
        flags_fragment: request.flags_fragment,
        ttl: request.ttl,
        protocol: IPPROTO_ICMP,
        checksum: 0,
        source: request.destination,
        destination: request.source,
    };
    let header_len = reply_header.emit_header(out)?;
    let reply_echo = IcmpEcho {
        kind: EchoKind::Reply,
        code: ICMP_ECHO_CODE,
        checksum: 0,
        identifier: request_echo.identifier,
        sequence: request_echo.sequence,
    };
    let echo_len = reply_echo.emit(request_payload, &mut out[header_len..])?;
    Ok(header_len + echo_len)
}
