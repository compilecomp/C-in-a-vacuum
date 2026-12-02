// CEP:FILE: source/kernel/civ-net/src/error.rs
// CEP:WHAT: The typed failure taxonomy for the whole packet codec and validation model: truncation, header-field rejections, fragment refusal, unsupported-protocol classifications, checksum mismatch, ARP layout violations, and UDP length containment.
// CEP:WHY: design.md 7.2 and 7.3 require inbound packet validation to fail closed with classified outcomes, and standards Law 6 (one error taxonomy per crate) bans ad-hoc booleans at the parse boundary; a single Copy enum lets every codec refusal be matched, counted, and tested as an exact arm instead of a silent drop (CIV-REQ-001; threat model TM-1).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: none; the taxonomy is plain data, every variant is produced by exactly the documented codec gate, and construction cannot fail.
// CEP:ASSUMES: The variants carry diagnostic payloads (offending values, needed versus available lengths) that are data only; error values are not secrets (CIV-REQ-009).
// CEP:COST: O(1) per construction and match; Copy type, no allocation.
// CEP:EVIDENCE: every variant is constructed and asserted in tests/net_tests.rs (adversarial matrix); error-arm exactness is pinned symbolically by the Kani harnesses in src/proofs.rs.
// CEP:SECURITY: The taxonomy is the fail-closed half of the anti-spoofing gate (design.md 7.3): every hostile input class a packet can carry has a named arm, so no malformed frame is silently interpreted (threat model TM-1).
//! The typed error taxonomy for the network codecs.

/// The single failure taxonomy for every codec in the crate.
///
/// Every variant corresponds to exactly one documented validation gate
/// and is reachable from the public API; the adversarial matrix in
/// `tests/net_tests.rs` constructs each one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NetError {
    /// A slice is shorter than the fixed header the codec needs.
    SliceTooShort {
        /// The fixed header length the codec required.
        needed: usize,
        /// The slice length the caller actually provided.
        available: usize,
    },
    /// The IPv4 version field is not four.
    BadVersion(u8),
    /// The IPv4 internet header length is below the five-word minimum.
    BadIhl(u8),
    /// The IPv4 total length fails containment: below the header
    /// length, beyond the slice, or above the u16 ceiling on the
    /// outbound compose path.
    BadTotalLength(u16),
    /// The datagram is an IPv4 fragment: a nonzero fragment offset or
    /// the more-fragments flag. Reassembly is ticket CEP-143.
    Fragmented {
        /// The raw fragment offset in eight-byte units.
        offset: u16,
        /// Whether the more-fragments flag was set.
        more_fragments: bool,
    },
    /// The EtherType is outside IPv4 and ARP at the dispatch gate.
    UnsupportedEtherType(u16),
    /// The IPv4 protocol field is outside ICMP and UDP.
    UnsupportedProtocol(u8),
    /// The ARP operation is outside request and reply.
    UnsupportedOp(u16),
    /// The ICMP message type is outside echo request and echo reply.
    UnsupportedType(u8),
    /// A checksum gate failed. `stored` is the checksum field as
    /// decoded; `carried` is the one's-complement sum the covered
    /// bytes actually folded to (all-ones is the passing value).
    ChecksumMismatch {
        /// The checksum field value as decoded from the packet.
        stored: u16,
        /// The one's-complement fold of the covered bytes as received.
        carried: u16,
    },
    /// The ARP frame violates the fixed Ethernet/IPv4 layout: wrong
    /// frame length, hardware type, protocol type, hardware address
    /// length, or protocol address length.
    BadArpLayout {
        /// Which layout constant was violated.
        check: ArpLayoutCheck,
        /// The offending field value (the frame length truncated to
        /// the u16 domain for the frame-length check).
        value: u16,
    },
    /// The UDP length field fails containment: below the eight-byte
    /// header minimum, beyond the available bytes, or above the u16
    /// ceiling on the outbound compose path.
    BadUdpLength {
        /// The declared or clamped-ceiling length value.
        declared: u16,
        /// The available or composed byte count it was checked against.
        available: usize,
    },
}

/// Which fixed ARP layout constant a [`NetError::BadArpLayout`]
/// violation broke.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArpLayoutCheck {
    /// The frame is not exactly the fixed ARP frame length.
    FrameLength,
    /// The hardware type is not Ethernet.
    HardwareType,
    /// The protocol type is not IPv4.
    ProtocolType,
    /// The hardware address length is not the Ethernet MAC width.
    HardwareLen,
    /// The protocol address length is not the IPv4 address width.
    ProtocolLen,
}
