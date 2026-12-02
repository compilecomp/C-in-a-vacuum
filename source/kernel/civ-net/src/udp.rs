// CEP:FILE: source/kernel/civ-net/src/udp.rs
// CEP:WHAT: The UDP datagram codec: source and destination ports, the length field with its containment gate (at least the eight-byte header, at most the available bytes), the optional-zero checksum policy (a zero checksum field means not computed and is never verified as a value), the pseudo-header checksum computation and verification for datagrams that carry one, and the outbound compose path that always computes and embeds the pseudo-header checksum.
// CEP:WHY: design.md 7.2 lists UDP as the transport the modeled stack carries first: a hostile or buggy sender can declare any length or omit the checksum, so containment and the documented optional-zero policy are the difference between trusting a length claim and certifying it (CIV-REQ-001, CIV-REQ-002, CIV-REQ-012; threat model TM-1: every datagram byte is untrusted).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: parse fails closed with SliceTooShort below the eight-byte header and BadUdpLength when the declared length is below the header minimum or beyond the slice; the payload handed back never extends past the declared length; checksum_valid returns false for the zero (not computed) checksum and for every corrupted nonzero checksum; compose fails closed with BadUdpLength above the u16 ceiling and SliceTooShort for undersized buffers (nothing written on the capacity failure); no panic path exists over arbitrary bytes.
// CEP:ASSUMES: The model's value fields (ports, length) are little-endian and the checksum field is big-endian in the checksum module's word order (crate byte-order declaration); the optional-zero policy is the IPv4 form (a zero checksum means not computed and is accepted without verification, documented, never silently verified as zero); the pseudo-header is the model's virtual layout (source, destination, a zero reserved byte, the protocol, and the UDP length in the model's value order) composed with the datagram through the one's-complement word sum, so verification never copies either part; parse does not verify the checksum because the pseudo-header needs the IPv4 addresses the caller holds; the socket API and its permission manager are tickets CEP-144 and CEP-145.
// CEP:COST: O(datagram length) for the checksum paths (one fold over the datagram plus the fixed twelve-byte pseudo-header); everything else is O(1) after its gate; constant memory, no allocation.
// CEP:EVIDENCE: containment arms, the zero-checksum policy, the compose round trip, and corruption detection asserted in test_udp_containment_and_pseudo_checksum (tests/net_tests.rs); the checksum paths are exercised symbolically through the shared kernel by harness NET-b01.
// CEP:SECURITY: UDP length claims are the classic truncation and smuggling vector (design.md 7.3): the containment gate certifies the payload against the bytes actually handed over, the optional-zero policy is explicit rather than assumed, and the port-based policy controls are the ticket CEP-145 consumer; all reads happen after the length gate (threat model TM-1).
//! The UDP datagram codec with pseudo-header checksum computation.

use crate::checksum;
use crate::error::NetError;
use crate::ipv4::{IPPROTO_UDP, IPV4_ADDR_LEN, IPV4_U16_FIELD};

/// The fixed UDP header length.
pub const UDP_HEADER_LEN: usize = 8;

/// The smallest legal value of the length field.
pub const UDP_LENGTH_MIN: u16 = UDP_HEADER_LEN as u16;

/// The largest representable length field.
pub const UDP_LENGTH_CEILING: u16 = u16::MAX;

/// The zero checksum field value: not computed.
pub const UDP_CHECKSUM_ABSENT: u16 = 0;

/// The pseudo-header length: both addresses, the reserved byte, the
/// protocol, and the length.
pub const UDP_PSEUDO_HEADER_LEN: usize = IPV4_ADDR_LEN + IPV4_ADDR_LEN + 1 + 1 + IPV4_U16_FIELD;

/// Offset of the source port.
pub const SRC_PORT_OFF: usize = 0;

/// Offset of the destination port.
pub const DST_PORT_OFF: usize = 2;

/// Offset of the length field.
pub const LENGTH_OFF: usize = 4;

/// Offset of the checksum field.
pub const CHECKSUM_OFF: usize = 6;

/// Offset of the source address inside the pseudo-header.
const PSEUDO_SRC_OFF: usize = 0;

/// Offset of the destination address inside the pseudo-header.
const PSEUDO_DST_OFF: usize = IPV4_ADDR_LEN;

/// Offset of the reserved byte inside the pseudo-header.
const PSEUDO_RESERVED_OFF: usize = PSEUDO_DST_OFF + IPV4_ADDR_LEN;

/// Offset of the protocol byte inside the pseudo-header.
const PSEUDO_PROTO_OFF: usize = PSEUDO_RESERVED_OFF + 1;

/// Offset of the length field inside the pseudo-header.
const PSEUDO_LEN_OFF: usize = PSEUDO_PROTO_OFF + 1;

/// A parsed or composed UDP datagram header.
///
/// The `checksum` member is the field as decoded: zero means not
/// computed (the documented IPv4 optional-zero policy), and any other
/// value is verified against the pseudo-header by
/// [`UdpDatagram::checksum_valid`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UdpDatagram {
    /// The source port.
    pub source_port: u16,
    /// The destination port.
    pub destination_port: u16,
    /// The length field (header plus payload).
    pub length: u16,
    /// The checksum field as decoded.
    pub checksum: u16,
}

/// Builds the model's twelve-byte pseudo-header: both addresses, a
/// zero reserved byte, the UDP protocol number, and the length field
/// in the model's value order.
// CEP:WHAT: Builds the fixed pseudo-header layout used by both checksum directions.
// CEP:WHY: The pseudo-header must be identical in compose and verify or the two directions drift; one private constructor keeps the layout defined exactly once (CIV-REQ-001).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over all field values.
// CEP:ASSUMES: The model's value order (little-endian) for the length word, per the crate byte-order declaration.
// CEP:COST: O(1): four fixed writes into a stack array.
// CEP:EVIDENCE: the compose-then-verify round trip in test_udp_containment_and_pseudo_checksum.
fn pseudo_header(
    source: &[u8; IPV4_ADDR_LEN],
    destination: &[u8; IPV4_ADDR_LEN],
    length: u16,
) -> [u8; UDP_PSEUDO_HEADER_LEN] {
    let mut pseudo = [0u8; UDP_PSEUDO_HEADER_LEN];
    pseudo[PSEUDO_SRC_OFF..PSEUDO_SRC_OFF + IPV4_ADDR_LEN].copy_from_slice(source);
    pseudo[PSEUDO_DST_OFF..PSEUDO_DST_OFF + IPV4_ADDR_LEN].copy_from_slice(destination);
    pseudo[PSEUDO_PROTO_OFF] = IPPROTO_UDP;
    pseudo[PSEUDO_LEN_OFF..PSEUDO_LEN_OFF + IPV4_U16_FIELD].copy_from_slice(&length.to_le_bytes());
    pseudo
}

impl UdpDatagram {
    /// Parses a UDP header from the front of `datagram`.
    ///
    /// Returns the header and the datagram payload: exactly the bytes
    /// from the header to the declared length, never past the
    /// caller's slice. The checksum is not verified here: the
    /// pseudo-header needs the IPv4 addresses, so verification is the
    /// caller's [`UdpDatagram::checksum_valid`] step, and a zero
    /// checksum field means not computed by the documented policy.
    // CEP:WHAT: Parses the UDP header with the length containment gate, returning the header and the exactly contained payload slice.
    // CEP:WHY: design.md 7.2: the UDP length claim must never extend the handed-over bytes (the anti-smuggling containment rule), and parse must stay decoupled from the IPv4 context the checksum verification needs (CIV-REQ-001, CIV-REQ-012; threat model TM-1).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(SliceTooShort) below eight bytes; Err(BadUdpLength) for a declared length below the header minimum or beyond the slice; no input panics and nothing is returned on rejection.
    // CEP:ASSUMES: Value fields little-endian, the checksum word big-endian (crate byte-order declaration); trailing bytes beyond the declared length are ignored padding.
    // CEP:COST: O(1): one length gate and four field decodes.
    // CEP:EVIDENCE: both BadUdpLength arms and the truncation arm in test_udp_containment_and_pseudo_checksum.
    // CEP:SECURITY: All reads happen after the length gate; the payload is certified against the slice, not the claim (threat model TM-1; CIV-REQ-012).
    pub fn parse(datagram: &[u8]) -> Result<(UdpDatagram, &[u8]), NetError> {
        if datagram.len() < UDP_HEADER_LEN {
            return Err(NetError::SliceTooShort {
                needed: UDP_HEADER_LEN,
                available: datagram.len(),
            });
        }
        let length = u16::from_le_bytes([datagram[LENGTH_OFF], datagram[LENGTH_OFF + 1]]);
        let declared = length as usize;
        if !(UDP_HEADER_LEN..=datagram.len()).contains(&declared) {
            return Err(NetError::BadUdpLength {
                declared: length,
                available: datagram.len(),
            });
        }
        let header = UdpDatagram {
            source_port: u16::from_le_bytes([datagram[SRC_PORT_OFF], datagram[SRC_PORT_OFF + 1]]),
            destination_port: u16::from_le_bytes([
                datagram[DST_PORT_OFF],
                datagram[DST_PORT_OFF + 1],
            ]),
            length,
            checksum: u16::from_be_bytes([datagram[CHECKSUM_OFF], datagram[CHECKSUM_OFF + 1]]),
        };
        Ok((header, &datagram[UDP_HEADER_LEN..declared]))
    }

    /// Whether the datagram carries a checksum at all (a nonzero
    /// field): the documented optional-zero policy.
    // CEP:WHAT: Reports whether the checksum field carries a computed value.
    // CEP:WHY: The optional-zero policy must be observable, not inferred from a false verification result: absent and corrupted are different facts for the caller's diagnostics (CIV-REQ-001).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: Zero encodes not computed (the IPv4 policy).
    // CEP:COST: O(1).
    // CEP:EVIDENCE: the absent-policy assertions in test_udp_containment_and_pseudo_checksum.
    #[inline]
    pub const fn checksum_present(&self) -> bool {
        self.checksum != UDP_CHECKSUM_ABSENT
    }

    /// Verifies the carried checksum against the pseudo-header for
    /// the datagram's IPv4 addresses, over the exact datagram bytes
    /// (header plus payload) as received.
    ///
    /// Returns false when the checksum is absent (not computed) and
    /// for every corrupted nonzero checksum. The verification folds
    /// the pseudo-header and the datagram as one one's-complement
    /// sum without copying either.
    // CEP:WHAT: Verifies the pseudo-header checksum over the received datagram bytes, false for the absent checksum.
    // CEP:WHY: design.md 7.2: the UDP checksum is the transport's only integrity end-to-end check in this increment, and it must cover the addresses (the anti-spoofing property: a sender cannot swap addresses without breaking it) (CIV-REQ-001, CIV-REQ-012; threat model TM-1).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; returns false for absent and mismatched checksums, never panics.
    // CEP:ASSUMES: The caller passes the same datagram slice parse read (checksum field included, big-endian word order) and the datagram's IPv4 source and destination addresses.
    // CEP:COST: O(datagram length): one fold over the datagram plus the fixed pseudo-header fold and one word sum.
    // CEP:EVIDENCE: verification, corruption, and absent-policy assertions in test_udp_containment_and_pseudo_checksum.
    // CEP:SECURITY: Address coverage means spoofed-address datagrams fail verification whenever the checksum was computed (design.md 7.3; threat model TM-1).
    pub fn checksum_valid(
        &self,
        source: [u8; IPV4_ADDR_LEN],
        destination: [u8; IPV4_ADDR_LEN],
        datagram: &[u8],
    ) -> bool {
        if !self.checksum_present() {
            return false;
        }
        let pseudo = pseudo_header(&source, &destination, self.length);
        checksum::ones_sum(checksum::fold(&pseudo), checksum::fold(datagram)) == checksum::ONES_WORD
    }

    /// Composes an outbound datagram (header plus `payload`) into
    /// `out`, always computing and embedding the pseudo-header
    /// checksum, and returns the bytes written.
    ///
    /// A computed checksum of zero is stored as all-ones (the classic
    /// substitution, because zero on the wire means not computed);
    /// verification accepts both zeros of the one's-complement domain
    /// by construction.
    // CEP:ID: NET-a10
    // CEP:WHAT: Composes the outbound UDP datagram with ports, exact length, and the pseudo-header checksum embedded (all-ones substitution for a computed zero).
    // CEP:WHY: design.md 7.2 requires exact outbound construction, and the checksum must cover the addresses so the outbound datagram carries the same anti-spoofing property the inbound verification enforces (CIV-REQ-001, CIV-REQ-012).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(BadUdpLength) when the datagram exceeds the u16 length ceiling; Err(SliceTooShort) when out cannot hold it; nothing is written on the capacity failure (the ceiling check runs first).
    // CEP:ASSUMES: The caller supplies the datagram's IPv4 source and destination addresses; value fields little-endian, the checksum word big-endian (crate byte-order declaration).
    // CEP:COST: O(payload): one fold over the zeroed datagram plus the pseudo-header fold and the payload copy.
    // CEP:EVIDENCE: compose-then-parse-then-verify round trip and the corruption arm in test_udp_containment_and_pseudo_checksum.
    // CEP:SECURITY: The embedded checksum certifies the outbound payload and addresses end to end; the capacity gate precedes every write (CIV-REQ-012).
    pub fn compose(
        source: [u8; IPV4_ADDR_LEN],
        destination: [u8; IPV4_ADDR_LEN],
        source_port: u16,
        destination_port: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, NetError> {
        let total = UDP_HEADER_LEN + payload.len();
        if total > UDP_LENGTH_CEILING as usize {
            return Err(NetError::BadUdpLength {
                declared: UDP_LENGTH_CEILING,
                available: total,
            });
        }
        if out.len() < total {
            return Err(NetError::SliceTooShort {
                needed: total,
                available: out.len(),
            });
        }
        out[SRC_PORT_OFF..SRC_PORT_OFF + IPV4_U16_FIELD]
            .copy_from_slice(&source_port.to_le_bytes());
        out[DST_PORT_OFF..DST_PORT_OFF + IPV4_U16_FIELD]
            .copy_from_slice(&destination_port.to_le_bytes());
        out[LENGTH_OFF..LENGTH_OFF + IPV4_U16_FIELD].copy_from_slice(&(total as u16).to_le_bytes());
        out[CHECKSUM_OFF] = 0;
        out[CHECKSUM_OFF + 1] = 0;
        out[UDP_HEADER_LEN..total].copy_from_slice(payload);
        let pseudo = pseudo_header(&source, &destination, total as u16);
        let mut checksum_value =
            !checksum::ones_sum(checksum::fold(&pseudo), checksum::fold(&out[..total]));
        if checksum_value == UDP_CHECKSUM_ABSENT {
            checksum_value = checksum::ONES_WORD;
        }
        out[CHECKSUM_OFF..CHECKSUM_OFF + IPV4_U16_FIELD]
            .copy_from_slice(&checksum_value.to_be_bytes());
        Ok(total)
    }
}
