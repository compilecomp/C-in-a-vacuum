// CEP:FILE: source/kernel/civ-net/src/ethernet.rs
// CEP:WHAT: The Ethernet II header codec: destination and source MAC addresses, the little-endian EtherType value field, the total typed EtherType classification (IPv4, ARP, or a typed Unsupported carrying the raw value), the dispatch gate that narrows the classification to the two protocols this stack increment models, and the emit direction with an exact round trip.
// CEP:WHY: design.md 7.2 lists Ethernet as the first protocol-stack component and design.md 0.3 makes the boundary explicit: the frame dispatcher must classify every EtherType without ever rejecting a structurally valid frame, so parse succeeds on any fourteen-byte slice and unknown types surface as the typed Unsupported classification, while the dispatch gate fails closed with UnsupportedEtherType for exactly the types no consumer exists for yet (tickets CEP-143 and CEP-144) (CIV-REQ-001; threat model TM-1: every frame byte is untrusted).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: parse fails closed with SliceTooShort for slices below the fixed fourteen-byte header and never fails on any longer slice regardless of content; emit fails closed with SliceTooShort for undersized output buffers and writes nothing on failure; supported_ether_type fails closed with UnsupportedEtherType for unknown types; no panic path exists over arbitrary bytes.
// CEP:ASSUMES: Ethernet II framing (no IEEE 802.3 length field interpretation: a length-shaped EtherType at or below 1500 decodes as the typed Unsupported classification, documented rather than rejected); the EtherType value field is little-endian per the crate's model byte order; VLAN tags and other encapsulations are out of model and appear as their tag EtherType value (0x8100 classifies as Unsupported).
// CEP:COST: O(1) per call: two fixed six-byte copies, one two-byte field read, and one three-way classification; constant memory, no allocation.
// CEP:EVIDENCE: truncation, classification, and round-trip assertions in test_ethernet_parse_rejects_truncated_frame and test_ethernet_round_trip_classifies_exactly (tests/net_tests.rs); Kani harness proof_ethernet_round_trip_fail_closed (NET-b02) proves parse totality, the round-trip identity, and exact classification over the full symbolic fourteen-byte space.
// CEP:SECURITY: The header codec is the first inbound gate on hostile frame bytes (design.md 7.2, 7.3; threat model TM-1): all reads happen after the fixed-length gate, so no MAC address or EtherType value can drive an out-of-bounds access, and the dispatcher's fail-closed gate keeps unmodeled protocols from reaching a consumer (CIV-REQ-012).
//! The Ethernet II header codec.

use crate::error::NetError;

/// Width of one MAC address in bytes.
pub const ETH_ADDR_LEN: usize = 6;

/// Width of the EtherType field in bytes.
pub const ETHERTYPE_BYTES: usize = 2;

/// The fixed Ethernet II header length: two addresses plus EtherType.
pub const ETH_HEADER_LEN: usize = ETH_ADDR_LEN + ETH_ADDR_LEN + ETHERTYPE_BYTES;

/// The EtherType value for IPv4.
pub const ETHERTYPE_IPV4: u16 = 0x0800;

/// The EtherType value for ARP.
pub const ETHERTYPE_ARP: u16 = 0x0806;

/// Offset of the destination address.
pub const DST_ADDR_OFF: usize = 0;

/// Offset of the source address.
pub const SRC_ADDR_OFF: usize = ETH_ADDR_LEN;

/// Offset of the EtherType field.
pub const ETHERTYPE_OFF: usize = ETH_ADDR_LEN + ETH_ADDR_LEN;

/// The typed EtherType classification of a frame.
///
/// Parse never fails on the EtherType value: unknown types (including
/// VLAN tags and length-shaped values) classify as
/// [`EtherType::Unsupported`] carrying the raw value, because a
/// structurally valid header is parseable regardless of which protocol
/// it carries. The dispatch gate
/// [`EthernetHeader::supported_ether_type`] narrows this to the two
/// protocols the modeled stack increment consumes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EtherType {
    /// Internet Protocol version four.
    Ipv4,
    /// Address Resolution Protocol.
    Arp,
    /// Any other value, carrying the raw EtherType.
    Unsupported(u16),
}

/// A parsed Ethernet II header.
///
/// The EtherType is kept as the raw value field so the codec round
/// trip is exact for every classification; the typed classification is
/// [`EthernetHeader::ether_type`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EthernetHeader {
    /// The destination MAC address, byte-exact as received.
    pub destination: [u8; ETH_ADDR_LEN],
    /// The source MAC address, byte-exact as received.
    pub source: [u8; ETH_ADDR_LEN],
    /// The raw EtherType value field as received.
    pub ether_type: u16,
}

impl EthernetHeader {
    /// Parses an Ethernet II header from the front of `frame`.
    ///
    /// Returns the header and the payload slice behind it. The only
    /// failure is [`NetError::SliceTooShort`] for frames below the
    /// fixed fourteen-byte header; every longer slice parses, with the
    /// EtherType classified (not rejected) per the model contract.
    // CEP:WHAT: Parses the fixed Ethernet II header with a single length gate before any field access.
    // CEP:WHY: design.md 7.2 makes Ethernet the frame boundary every inbound packet crosses; one up-front fixed-length gate is what makes every later field read provably in bounds over arbitrary bytes (CIV-REQ-001, CIV-REQ-002; threat model TM-1).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(SliceTooShort) with the needed and available lengths when the frame is under fourteen bytes; no other failure exists and no input panics.
    // CEP:ASSUMES: Ethernet II framing; the EtherType field is little-endian per the model byte order.
    // CEP:COST: O(1): one length compare, two fixed copies, one field decode.
    // CEP:EVIDENCE: harness NET-b02 (parse totality and exact decode over the full symbolic space); truncation and classification tests in tests/net_tests.rs.
    // CEP:SECURITY: Untrusted frame bytes; all reads occur after the length gate (threat model TM-1; CIV-REQ-012).
    pub fn parse(frame: &[u8]) -> Result<(EthernetHeader, &[u8]), NetError> {
        if frame.len() < ETH_HEADER_LEN {
            return Err(NetError::SliceTooShort {
                needed: ETH_HEADER_LEN,
                available: frame.len(),
            });
        }
        let mut destination = [0u8; ETH_ADDR_LEN];
        destination.copy_from_slice(&frame[DST_ADDR_OFF..DST_ADDR_OFF + ETH_ADDR_LEN]);
        let mut source = [0u8; ETH_ADDR_LEN];
        source.copy_from_slice(&frame[SRC_ADDR_OFF..SRC_ADDR_OFF + ETH_ADDR_LEN]);
        let ether_type = u16::from_le_bytes([frame[ETHERTYPE_OFF], frame[ETHERTYPE_OFF + 1]]);
        let header = EthernetHeader {
            destination,
            source,
            ether_type,
        };
        Ok((header, &frame[ETH_HEADER_LEN..]))
    }

    /// Writes the header into the front of `out` and returns the
    /// number of bytes written.
    ///
    /// Fails closed with [`NetError::SliceTooShort`] for buffers below
    /// the fixed header length, writing nothing in that case.
    // CEP:WHAT: Emits the Ethernet II header into a caller buffer with one up-front capacity gate.
    // CEP:WHY: design.md 7.2 requires the outbound direction to construct exact headers; the capacity gate keeps the writes provably in bounds and transactional on failure (CIV-REQ-001, CIV-REQ-002).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(SliceTooShort) with the needed and available lengths for an undersized buffer; nothing is written on failure.
    // CEP:ASSUMES: The EtherType field is little-endian per the model byte order; the caller owns the buffer.
    // CEP:COST: O(1): one capacity compare and three fixed copies.
    // CEP:EVIDENCE: round-trip identity pinned by harness NET-b02 and test_ethernet_round_trip_classifies_exactly.
    // CEP:SECURITY: Output buffer is kernel-owned caller memory; no untrusted value can drive an out-of-bounds write (CIV-REQ-012).
    pub fn emit(&self, out: &mut [u8]) -> Result<usize, NetError> {
        if out.len() < ETH_HEADER_LEN {
            return Err(NetError::SliceTooShort {
                needed: ETH_HEADER_LEN,
                available: out.len(),
            });
        }
        out[DST_ADDR_OFF..DST_ADDR_OFF + ETH_ADDR_LEN].copy_from_slice(&self.destination);
        out[SRC_ADDR_OFF..SRC_ADDR_OFF + ETH_ADDR_LEN].copy_from_slice(&self.source);
        out[ETHERTYPE_OFF..ETHERTYPE_OFF + ETHERTYPE_BYTES]
            .copy_from_slice(&self.ether_type.to_le_bytes());
        Ok(ETH_HEADER_LEN)
    }

    /// The typed EtherType classification of this header.
    ///
    /// A total function: IPv4 and ARP decode to their variants and
    /// every other value to [`EtherType::Unsupported`] carrying the raw
    /// value. Parse succeeds for all of them.
    // CEP:WHAT: Classifies the raw EtherType into the typed three-way enum.
    // CEP:WHY: The design.md 7.2 dispatcher must classify unknown protocol values as data (a valid frame is parseable whatever it carries) while the two modeled protocols reach their consumers; a total classification keeps the distinction between malformed and merely unmodeled exact (CIV-REQ-001).
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total over all EtherType values.
    // CEP:ASSUMES: The modeled protocols at this increment are exactly IPv4 and ARP.
    // CEP:COST: O(1): at most two compares.
    // CEP:EVIDENCE: exact-classification assertions in harness NET-b02 and the classification test.
    #[inline]
    pub const fn ether_type(&self) -> EtherType {
        if self.ether_type == ETHERTYPE_IPV4 {
            EtherType::Ipv4
        } else if self.ether_type == ETHERTYPE_ARP {
            EtherType::Arp
        } else {
            EtherType::Unsupported(self.ether_type)
        }
    }

    /// The dispatch gate: the EtherType narrowed to the protocols this
    /// stack increment consumes.
    ///
    /// Fails closed with [`NetError::UnsupportedEtherType`] carrying
    /// the raw value for every type no modeled consumer exists for
    /// (IPv6 and the higher layers are ticket CEP-144). This is the
    /// error channel for exactly the [`EtherType::Unsupported`] arm of
    /// the total classification.
    // CEP:WHAT: Narrows the typed EtherType classification to the two modeled protocols, failing closed otherwise.
    // CEP:WHY: design.md 7.3 anti-spoofing validation requires the stack to refuse to interpret protocols it has no validated consumer for; the typed error keeps the refusal observable and testable where the classification alone is data (CIV-REQ-012; threat model TM-1).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(UnsupportedEtherType(raw)) for every value outside IPv4 and ARP; no other failure exists.
    // CEP:ASSUMES: The consumers at this increment are the ARP and IPv4 codecs in this crate.
    // CEP:COST: O(1): one classification plus one match.
    // CEP:EVIDENCE: UnsupportedEtherType arm asserted in test_ethernet_round_trip_classifies_exactly and harness NET-b02.
    #[inline]
    pub fn supported_ether_type(&self) -> Result<EtherType, NetError> {
        match self.ether_type() {
            EtherType::Unsupported(raw) => Err(NetError::UnsupportedEtherType(raw)),
            known => Ok(known),
        }
    }
}
