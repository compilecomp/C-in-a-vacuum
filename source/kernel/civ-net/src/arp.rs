// CEP:FILE: source/kernel/civ-net/src/arp.rs
// CEP:WHAT: The ARP frame codec for Ethernet hardware and IPv4 protocol addresses: the fixed twenty-eight-byte layout gate (hardware type, protocol type, hardware and protocol address lengths, frame length), the request and reply operation classification, byte-exact sender and target address fields, and the emit direction with an exact round trip.
// CEP:WHY: design.md 7.2 lists ARP as a protocol-stack component and design.md 7.3 makes address resolution input part of anti-spoofing validation: a hostile or buggy peer can send frames with wrong hardware or protocol types, wrong address lengths, or oversized layouts, so the codec must fail closed on every layout violation before any address is trusted (CIV-REQ-001, CIV-REQ-012; threat model TM-1: every frame byte is untrusted).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: parse fails closed in a fixed order: SliceTooShort below the fixed twenty-eight-byte frame, BadArpLayout(FrameLength) above it, BadArpLayout for each wrong layout constant (hardware type, protocol type, hardware length, protocol length), and UnsupportedOp for operations outside request and reply; emit fails closed with SliceTooShort for undersized buffers and writes nothing on failure; no panic path exists over arbitrary bytes.
// CEP:ASSUMES: The Ethernet/IPv4 ARP dialect only (hardware type one, protocol type 0x0800, hardware address length six, protocol address length four): other dialects fail closed as layout violations rather than being interpreted; the operation and type value fields are little-endian per the crate's model byte order; the addresses are opaque byte sequences with no order; inverse resolution, ATMARP, and probe or announcement operations are out of model (ticket CEP-144 covers the broader control-plane layers).
// CEP:COST: O(1) per call: one length compare pair, four layout compares, one operation decode, and four fixed address copies; constant memory, no allocation.
// CEP:EVIDENCE: every layout arm, the operation arm, and the round trip asserted in test_arp_parse_rejects_wrong_layout and test_arp_parse_rejects_unknown_operation (tests/net_tests.rs); Kani harness proof_arp_layout_exact (NET-b04) proves the exact iff acceptance condition, byte-exact field decode, and the emit(parse) identity over the full symbolic twenty-eight-byte space.
// CEP:SECURITY: ARP is the classic spoofing surface (design.md 7.3): a forged sender address pair passes this codec's structural gate by design (only layout is checkable at the codec layer) and the anti-spoofing policy that consumes the decoded pairs is ticket CEP-145; all reads happen after the fixed-length gate, so no field can drive an out-of-bounds access (threat model TM-1).
//! The ARP frame codec for Ethernet hardware and IPv4 protocol addresses.

use crate::error::{ArpLayoutCheck, NetError};
use crate::ethernet::ETH_ADDR_LEN;
use crate::ipv4::IPV4_ADDR_LEN;

/// Width of a u16 field in the ARP frame.
pub const ARP_U16_FIELD: usize = 2;

/// The fixed ARP field area before the addresses: hardware and
/// protocol types, both address lengths, and the operation.
pub const ARP_FIXED_FIELDS_LEN: usize = ARP_U16_FIELD + ARP_U16_FIELD + 1 + 1 + ARP_U16_FIELD;

/// The exact ARP frame length for the Ethernet/IPv4 dialect.
pub const ARP_FRAME_LEN: usize =
    ARP_FIXED_FIELDS_LEN + ETH_ADDR_LEN + IPV4_ADDR_LEN + ETH_ADDR_LEN + IPV4_ADDR_LEN;

/// The hardware type for Ethernet.
pub const ARP_HWTYPE_ETHERNET: u16 = 1;

/// The protocol type for IPv4.
pub const ARP_PTYPE_IPV4: u16 = 0x0800;

/// The hardware address length for Ethernet MACs.
pub const ARP_HLEN_ETHERNET: u8 = 6;

/// The protocol address length for IPv4 addresses.
pub const ARP_PLEN_IPV4: u8 = 4;

/// The operation code for a request.
pub const ARP_OP_REQUEST: u16 = 1;

/// The operation code for a reply.
pub const ARP_OP_REPLY: u16 = 2;

/// Offset of the hardware type.
pub const HWTYPE_OFF: usize = 0;

/// Offset of the protocol type.
pub const PTYPE_OFF: usize = ARP_U16_FIELD;

/// Offset of the hardware address length.
pub const HLEN_OFF: usize = PTYPE_OFF + ARP_U16_FIELD;

/// Offset of the protocol address length.
pub const PLEN_OFF: usize = HLEN_OFF + 1;

/// Offset of the operation.
pub const OP_OFF: usize = PLEN_OFF + 1;

/// Offset of the sender hardware address.
pub const SENDER_HW_OFF: usize = ARP_FIXED_FIELDS_LEN;

/// Offset of the sender protocol address.
pub const SENDER_PROTO_OFF: usize = SENDER_HW_OFF + ETH_ADDR_LEN;

/// Offset of the target hardware address.
pub const TARGET_HW_OFF: usize = SENDER_PROTO_OFF + IPV4_ADDR_LEN;

/// Offset of the target protocol address.
pub const TARGET_PROTO_OFF: usize = TARGET_HW_OFF + ETH_ADDR_LEN;

/// The ARP operation classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArpOperation {
    /// A resolution request.
    Request,
    /// A resolution reply.
    Reply,
}

/// A parsed ARP frame for the Ethernet/IPv4 dialect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ArpFrame {
    /// The request or reply operation.
    pub operation: ArpOperation,
    /// The sender hardware (MAC) address, byte-exact as received.
    pub sender_hardware: [u8; ETH_ADDR_LEN],
    /// The sender protocol (IPv4) address, byte-exact as received.
    pub sender_protocol: [u8; IPV4_ADDR_LEN],
    /// The target hardware (MAC) address, byte-exact as received.
    pub target_hardware: [u8; ETH_ADDR_LEN],
    /// The target protocol (IPv4) address, byte-exact as received.
    pub target_protocol: [u8; IPV4_ADDR_LEN],
}

impl ArpFrame {
    /// Parses an ARP frame of exactly the fixed Ethernet/IPv4 layout.
    ///
    /// The gate order is fixed: frame length (short, then long),
    /// hardware type, protocol type, hardware address length, protocol
    /// address length, then the operation. The addresses decode
    /// byte-exact only after every layout constant has passed.
    // CEP:ID: NET-a02
    // CEP:WHAT: Parses the fixed Ethernet/IPv4 ARP layout with exact-length and constant gates before any address read, classifying the operation.
    // CEP:WHY: design.md 7.2 and 7.3: ARP frames arrive from untrusted peers and a wrong hlen or plen would misalign every address field, so fail-closed layout validation before field access is the anti-spoofing precondition for trusting any decoded address pair (CIV-REQ-001, CIV-REQ-012; threat model TM-1).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err in the documented fixed order: SliceTooShort (below frame length), BadArpLayout(FrameLength) (above it), BadArpLayout(HardwareType/ProtocolType/HardwareLen/ProtocolLen) (wrong constants), UnsupportedOp (operation outside request and reply); no input panics and no partial frame is returned.
    // CEP:ASSUMES: Ethernet/IPv4 dialect only; the type and operation value fields are little-endian per the model byte order; exact frame length (no trailing pad bytes are tolerated on this codec's slice).
    // CEP:COST: O(1): six compares and four fixed copies.
    // CEP:EVIDENCE: harness NET-b04 proves the exact iff condition, the error arms, and byte-exact decode over the full symbolic frame; the layout and operation tests drive every arm concretely.
    // CEP:SECURITY: All reads occur after the exact-length gate (threat model TM-1); decoded address pairs are certified structurally valid only, and the spoofing policy above them is ticket CEP-145.
    pub fn parse(frame: &[u8]) -> Result<ArpFrame, NetError> {
        if frame.len() < ARP_FRAME_LEN {
            return Err(NetError::SliceTooShort {
                needed: ARP_FRAME_LEN,
                available: frame.len(),
            });
        }
        if frame.len() > ARP_FRAME_LEN {
            return Err(NetError::BadArpLayout {
                check: ArpLayoutCheck::FrameLength,
                value: frame.len() as u16,
            });
        }
        let hardware_type = u16::from_le_bytes([frame[HWTYPE_OFF], frame[HWTYPE_OFF + 1]]);
        if hardware_type != ARP_HWTYPE_ETHERNET {
            return Err(NetError::BadArpLayout {
                check: ArpLayoutCheck::HardwareType,
                value: hardware_type,
            });
        }
        let protocol_type = u16::from_le_bytes([frame[PTYPE_OFF], frame[PTYPE_OFF + 1]]);
        if protocol_type != ARP_PTYPE_IPV4 {
            return Err(NetError::BadArpLayout {
                check: ArpLayoutCheck::ProtocolType,
                value: protocol_type,
            });
        }
        let hardware_len = frame[HLEN_OFF];
        if hardware_len != ARP_HLEN_ETHERNET {
            return Err(NetError::BadArpLayout {
                check: ArpLayoutCheck::HardwareLen,
                value: hardware_len as u16,
            });
        }
        let protocol_len = frame[PLEN_OFF];
        if protocol_len != ARP_PLEN_IPV4 {
            return Err(NetError::BadArpLayout {
                check: ArpLayoutCheck::ProtocolLen,
                value: protocol_len as u16,
            });
        }
        let operation_raw = u16::from_le_bytes([frame[OP_OFF], frame[OP_OFF + 1]]);
        let operation = if operation_raw == ARP_OP_REQUEST {
            ArpOperation::Request
        } else if operation_raw == ARP_OP_REPLY {
            ArpOperation::Reply
        } else {
            return Err(NetError::UnsupportedOp(operation_raw));
        };
        let mut sender_hardware = [0u8; ETH_ADDR_LEN];
        sender_hardware.copy_from_slice(&frame[SENDER_HW_OFF..SENDER_HW_OFF + ETH_ADDR_LEN]);
        let mut sender_protocol = [0u8; IPV4_ADDR_LEN];
        sender_protocol.copy_from_slice(&frame[SENDER_PROTO_OFF..SENDER_PROTO_OFF + IPV4_ADDR_LEN]);
        let mut target_hardware = [0u8; ETH_ADDR_LEN];
        target_hardware.copy_from_slice(&frame[TARGET_HW_OFF..TARGET_HW_OFF + ETH_ADDR_LEN]);
        let mut target_protocol = [0u8; IPV4_ADDR_LEN];
        target_protocol.copy_from_slice(&frame[TARGET_PROTO_OFF..TARGET_PROTO_OFF + IPV4_ADDR_LEN]);
        Ok(ArpFrame {
            operation,
            sender_hardware,
            sender_protocol,
            target_hardware,
            target_protocol,
        })
    }

    /// Writes the frame into `out` and returns the bytes written.
    ///
    /// Fails closed with [`NetError::SliceTooShort`] for buffers below
    /// the fixed frame length, writing nothing in that case. For any
    /// frame that parsed successfully, emitting it reproduces the
    /// original bytes exactly.
    // CEP:ID: NET-a03
    // CEP:WHAT: Emits the Ethernet/IPv4 ARP frame into a caller buffer with the fixed layout constants and a one-gate capacity check.
    // CEP:WHY: design.md 7.2 requires the outbound direction (replying to or probing peers) to construct the exact fixed layout; the capacity gate keeps every write in bounds and the emit(parse) identity (harness NET-b04) keeps the two directions from drifting (CIV-REQ-001, CIV-REQ-002).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(SliceTooShort) for an undersized buffer; nothing is written on failure.
    // CEP:ASSUMES: The value fields are little-endian per the model byte order; the operation is one of the two modeled arms.
    // CEP:COST: O(1): one capacity compare and ten fixed writes.
    // CEP:EVIDENCE: the emit(parse) byte identity is pinned by harness NET-b04 and the round-trip half of the layout test.
    // CEP:SECURITY: Output buffer is kernel-owned caller memory; no field can drive an out-of-bounds write (CIV-REQ-012).
    pub fn emit(&self, out: &mut [u8]) -> Result<usize, NetError> {
        if out.len() < ARP_FRAME_LEN {
            return Err(NetError::SliceTooShort {
                needed: ARP_FRAME_LEN,
                available: out.len(),
            });
        }
        out[HWTYPE_OFF..HWTYPE_OFF + ARP_U16_FIELD]
            .copy_from_slice(&ARP_HWTYPE_ETHERNET.to_le_bytes());
        out[PTYPE_OFF..PTYPE_OFF + ARP_U16_FIELD].copy_from_slice(&ARP_PTYPE_IPV4.to_le_bytes());
        out[HLEN_OFF] = ARP_HLEN_ETHERNET;
        out[PLEN_OFF] = ARP_PLEN_IPV4;
        let operation = match self.operation {
            ArpOperation::Request => ARP_OP_REQUEST,
            ArpOperation::Reply => ARP_OP_REPLY,
        };
        out[OP_OFF..OP_OFF + ARP_U16_FIELD].copy_from_slice(&operation.to_le_bytes());
        out[SENDER_HW_OFF..SENDER_HW_OFF + ETH_ADDR_LEN].copy_from_slice(&self.sender_hardware);
        out[SENDER_PROTO_OFF..SENDER_PROTO_OFF + IPV4_ADDR_LEN]
            .copy_from_slice(&self.sender_protocol);
        out[TARGET_HW_OFF..TARGET_HW_OFF + ETH_ADDR_LEN].copy_from_slice(&self.target_hardware);
        out[TARGET_PROTO_OFF..TARGET_PROTO_OFF + IPV4_ADDR_LEN]
            .copy_from_slice(&self.target_protocol);
        Ok(ARP_FRAME_LEN)
    }
}
