// CEP:FILE: source/kernel/civ-net/src/ipv4.rs
// CEP:WHAT: The IPv4 header codec: the version and IHL gates, the DSCP/ECN byte, the total-length containment check (no truncation trust), the identification and flags/fragment words with the typed fragment refusal, TTL, the ICMP/UDP protocol classification, the one's-complement header checksum gate, the byte-exact source and destination addresses, and the outbound path (option-free header emit with a freshly computed exact checksum plus the compose constructor).
// CEP:WHY: design.md 7.2 lists IPv4 as the protocol-stack component every ICMP and UDP datagram rides on and design.md 7.3 makes the validated addresses the input to anti-spoofing validation: a hostile or buggy sender can set any version, IHL, or length value, fragment the datagram, or corrupt the checksum, so every field read must happen only after the corresponding gate (CIV-REQ-001, CIV-REQ-002, CIV-REQ-012; threat model TM-1: every datagram byte is untrusted).
// CEP:CLASS: CEP-1
// CEP:STATUS: complete
// CEP:FAILURE: parse fails closed in a fixed order: SliceTooShort (below the minimum header), BadVersion (version not four), BadIhl (IHL below five), BadTotalLength (total length below the derived header length or beyond the slice), Fragmented (nonzero offset or the more-fragments flag; reassembly is ticket CEP-143), UnsupportedProtocol (protocol outside ICMP and UDP), ChecksumMismatch (the folded header sum is not all-ones); emit_header and emit fail closed with SliceTooShort for undersized buffers and emit additionally refuses a total-length field inconsistent with the payload it is asked to write (BadTotalLength); compose fails closed with UnsupportedProtocol and BadTotalLength; no panic path exists over arbitrary bytes.
// CEP:ASSUMES: The model's value fields (total length, identification, flags/fragment word) are little-endian and the checksum field is big-endian in the checksum module's word order (crate byte-order declaration); options-bearing headers (IHL above five) parse with the payload starting at the derived header length and re-emit fails closed on the length gate because the outbound path is option-free; the payload handed back is exactly the declared datagram payload (trailing bytes beyond the total length are padding the model ignores, documented containment); the outbound TTL, DSCP/ECN, and flag policy is the caller's (compose fixes the best-effort zero-DSCP unfragmented form and preserves caller fields otherwise).
// CEP:COST: O(header length) per parse: the checksum fold is one load and one end-around step per word pair; every other field is O(1) after its gate; emit is O(header plus payload) with one fold pass; constant memory, no allocation.
// CEP:EVIDENCE: version, IHL, length, fragment, protocol, and checksum arms plus the exact emit round trip asserted in test_ipv4_parse_rejects_version_ihl_length, test_ipv4_parse_rejects_fragments, and test_ipv4_checksum_rejects_corruption (tests/net_tests.rs); Kani harness proof_ipv4_parse_fail_closed (NET-b03) proves the exact iff acceptance condition and byte-exact decode over the symbolic twenty-byte space with a consistent-by-construction checksum.
// CEP:SECURITY: The header codec is the network layer's inbound gate (design.md 7.2, 7.3; threat model TM-1): all field reads happen after the length and IHL gates so no hostile value can drive an out-of-bounds access, the containment check refuses to trust any length beyond the bytes actually handed over (CIV-REQ-012), and the checksum gate is integrity only — a crafted summing-correct header still passes, which is what the structural gates and the ticket CEP-145 policy engine exist to constrain.
//! The IPv4 header codec.

use crate::checksum;
use crate::error::NetError;

/// Width of one IPv4 address in bytes.
pub const IPV4_ADDR_LEN: usize = 4;

/// Width of one u16 field in the header.
pub const IPV4_U16_FIELD: usize = 2;

/// The IP version this codec accepts.
pub const IPV4_VERSION: u8 = 4;

/// The minimum (and the outbound) internet header length in words.
pub const IPV4_MIN_IHL: u8 = 5;

/// Bytes per internet header length word.
pub const IHL_BYTES_PER_WORD: usize = 4;

/// The fixed option-free header length.
pub const IPV4_MIN_HEADER_LEN: usize = IPV4_MIN_IHL as usize * IHL_BYTES_PER_WORD;

/// The largest representable total length.
pub const IPV4_TOTAL_LENGTH_CEILING: u16 = u16::MAX;

/// The protocol number for ICMP.
pub const IPPROTO_ICMP: u8 = 1;

/// The protocol number for UDP.
pub const IPPROTO_UDP: u8 = 17;

/// The bit shift separating version and IHL in the first byte.
pub const VERSION_IHL_SHIFT: u8 = 4;

/// The low-nibble mask extracting the IHL.
pub const IHL_MASK: u8 = 0x0F;

/// The mask extracting the fragment offset from the flags word.
pub const FRAGMENT_OFFSET_MASK: u16 = 0x1FFF;

/// The more-fragments flag.
pub const MORE_FRAGMENTS_FLAG: u16 = 0x2000;

/// The don't-fragment flag (accepted, never required).
pub const DONT_FRAGMENT_FLAG: u16 = 0x4000;

/// The outbound default for the DSCP/ECN byte: best effort.
pub const IPV4_DSCP_ECN_DEFAULT: u8 = 0;

/// The outbound default for the flags word: unfragmented, no flags.
pub const IPV4_FLAGS_DEFAULT: u16 = 0;

/// Offset of the version and IHL byte.
pub const VERSION_IHL_OFF: usize = 0;

/// Offset of the DSCP/ECN byte.
pub const DSCP_ECN_OFF: usize = 1;

/// Offset of the total length field.
pub const TOTAL_LEN_OFF: usize = 2;

/// Offset of the identification field.
pub const IDENT_OFF: usize = 4;

/// Offset of the flags and fragment offset word.
pub const FLAGS_FRAG_OFF: usize = 6;

/// Offset of the time-to-live byte.
pub const TTL_OFF: usize = 8;

/// Offset of the protocol byte.
pub const PROTOCOL_OFF: usize = 9;

/// Offset of the header checksum field.
pub const CHECKSUM_OFF: usize = 10;

/// Offset of the source address.
pub const SRC_ADDR_OFF: usize = 12;

/// Offset of the destination address.
pub const DST_ADDR_OFF: usize = 16;

/// A parsed or composed IPv4 header.
///
/// The parsed form certifies every field below; the `checksum` member
/// holds the field as decoded (diagnostic on the inbound path, ignored
/// by the outbound path, which always recomputes). The IHL is not
/// stored: options-bearing inbound headers are accepted with their
/// payload starting at the derived header length, and the outbound
/// path is the option-free twenty-byte form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv4Header {
    /// The DSCP/ECN byte as received or composed.
    pub dscp_ecn: u8,
    /// The total length field (header plus payload).
    pub total_length: u16,
    /// The identification field.
    pub identification: u16,
    /// The raw flags and fragment offset word.
    pub flags_fragment: u16,
    /// The time to live.
    pub ttl: u8,
    /// The protocol number (ICMP or UDP on every accepted header).
    pub protocol: u8,
    /// The checksum field as decoded on the inbound path.
    pub checksum: u16,
    /// The source address, byte-exact as received.
    pub source: [u8; IPV4_ADDR_LEN],
    /// The destination address, byte-exact as received.
    pub destination: [u8; IPV4_ADDR_LEN],
}

impl Ipv4Header {
    /// Parses an IPv4 header from the front of `datagram`.
    ///
    /// Returns the header and the datagram payload: exactly the bytes
    /// from the derived header length to the declared total length,
    /// never past the caller's slice. The gate order is fixed: length,
    /// version, IHL, total-length containment, fragment refusal,
    /// protocol, checksum.
    // CEP:ID: NET-a04
    // CEP:WHAT: Parses the IPv4 header through the seven documented gates, returning the header and the exactly contained payload slice.
    // CEP:WHY: design.md 7.2 and 7.3: the IPv4 header is the most hostile-by-construction structure the stack parses (every field can claim lengths the bytes do not back), and the anti-spoofing consumer needs certified addresses, so the fail-closed gate chain before any field access is the layer's whole inbound contract (CIV-REQ-001, CIV-REQ-002, CIV-REQ-012; threat model TM-1).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err in the documented fixed order (SliceTooShort, BadVersion, BadIhl, BadTotalLength, Fragmented, UnsupportedProtocol, ChecksumMismatch); no input panics and nothing is returned on any rejection.
    // CEP:ASSUMES: Value fields little-endian, checksum word big-endian (crate byte-order declaration); trailing bytes beyond the declared total length are ignored padding; options are skipped structurally (IHL above five) with no interpretation.
    // CEP:COST: O(header length): the checksum fold dominates; one field decode per gate before it.
    // CEP:EVIDENCE: every error arm driven in the IPv4 tests; harness NET-b03 proves the exact iff acceptance condition and byte-exact decode over the symbolic space.
    // CEP:SECURITY: All reads happen after the corresponding gate (threat model TM-1); the containment check refuses every length claim beyond the handed-over bytes, which is the truncation-trust refusal (CIV-REQ-012).
    pub fn parse(datagram: &[u8]) -> Result<(Ipv4Header, &[u8]), NetError> {
        if datagram.len() < IPV4_MIN_HEADER_LEN {
            return Err(NetError::SliceTooShort {
                needed: IPV4_MIN_HEADER_LEN,
                available: datagram.len(),
            });
        }
        let version_ihl = datagram[VERSION_IHL_OFF];
        let version = version_ihl >> VERSION_IHL_SHIFT;
        if version != IPV4_VERSION {
            return Err(NetError::BadVersion(version));
        }
        let ihl = version_ihl & IHL_MASK;
        if ihl < IPV4_MIN_IHL {
            return Err(NetError::BadIhl(ihl));
        }
        let header_len = ihl as usize * IHL_BYTES_PER_WORD;
        let total_length =
            u16::from_le_bytes([datagram[TOTAL_LEN_OFF], datagram[TOTAL_LEN_OFF + 1]]);
        let declared = total_length as usize;
        if !(header_len..=datagram.len()).contains(&declared) {
            return Err(NetError::BadTotalLength(total_length));
        }
        let flags_fragment =
            u16::from_le_bytes([datagram[FLAGS_FRAG_OFF], datagram[FLAGS_FRAG_OFF + 1]]);
        let fragment_offset = flags_fragment & FRAGMENT_OFFSET_MASK;
        let more_fragments = (flags_fragment & MORE_FRAGMENTS_FLAG) != 0;
        if fragment_offset != 0 || more_fragments {
            return Err(NetError::Fragmented {
                offset: fragment_offset,
                more_fragments,
            });
        }
        let protocol = datagram[PROTOCOL_OFF];
        if protocol != IPPROTO_ICMP && protocol != IPPROTO_UDP {
            return Err(NetError::UnsupportedProtocol(protocol));
        }
        let checksum_word =
            u16::from_be_bytes([datagram[CHECKSUM_OFF], datagram[CHECKSUM_OFF + 1]]);
        let carried = checksum::fold(&datagram[..header_len]);
        if carried != checksum::ONES_WORD {
            return Err(NetError::ChecksumMismatch {
                stored: checksum_word,
                carried,
            });
        }
        let mut source = [0u8; IPV4_ADDR_LEN];
        source.copy_from_slice(&datagram[SRC_ADDR_OFF..SRC_ADDR_OFF + IPV4_ADDR_LEN]);
        let mut destination = [0u8; IPV4_ADDR_LEN];
        destination.copy_from_slice(&datagram[DST_ADDR_OFF..DST_ADDR_OFF + IPV4_ADDR_LEN]);
        let header = Ipv4Header {
            dscp_ecn: datagram[DSCP_ECN_OFF],
            total_length,
            identification: u16::from_le_bytes([datagram[IDENT_OFF], datagram[IDENT_OFF + 1]]),
            flags_fragment,
            ttl: datagram[TTL_OFF],
            protocol,
            checksum: checksum_word,
            source,
            destination,
        };
        Ok((header, &datagram[header_len..declared]))
    }

    /// Composes an outbound header for `payload_len` payload bytes.
    ///
    /// The composed form is the best-effort unfragmented datagram:
    /// DSCP/ECN zero and no flags (the caller's queueing policy owns
    /// those knobs through the public fields). Fails closed when the
    /// protocol is outside the two modeled transports or the total
    /// length does not fit the field. The checksum member is left
    /// zero; [`Ipv4Header::emit`] computes the exact value.
    // CEP:WHAT: Composes the outbound best-effort unfragmented IPv4 header with the protocol and length gates.
    // CEP:WHY: design.md 7.2 requires exact outbound header construction; one validated constructor keeps the outbound surface from assembling headers the inbound gate would reject (CIV-REQ-001).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(UnsupportedProtocol) outside ICMP and UDP; Err(BadTotalLength) at the u16 ceiling; no other failure exists.
    // CEP:ASSUMES: The outbound path is option-free (IHL five) with zero DSCP/ECN and no flags; TTL and identification are caller policy.
    // CEP:COST: O(1): two compares and one length computation.
    // CEP:EVIDENCE: compose-and-emit round trip in test_ipv4_checksum_rejects_corruption; the reply construction in harness NET-b05 and the echo test.
    // CEP:SECURITY: The protocol gate fails closed on unmodeled transports before any bytes are built (CIV-REQ-012).
    pub fn compose(
        protocol: u8,
        identification: u16,
        ttl: u8,
        source: [u8; IPV4_ADDR_LEN],
        destination: [u8; IPV4_ADDR_LEN],
        payload_len: usize,
    ) -> Result<Ipv4Header, NetError> {
        if protocol != IPPROTO_ICMP && protocol != IPPROTO_UDP {
            return Err(NetError::UnsupportedProtocol(protocol));
        }
        let total = IPV4_MIN_HEADER_LEN + payload_len;
        if total > IPV4_TOTAL_LENGTH_CEILING as usize {
            return Err(NetError::BadTotalLength(IPV4_TOTAL_LENGTH_CEILING));
        }
        Ok(Ipv4Header {
            dscp_ecn: IPV4_DSCP_ECN_DEFAULT,
            total_length: total as u16,
            identification,
            flags_fragment: IPV4_FLAGS_DEFAULT,
            ttl,
            protocol,
            checksum: 0,
            source,
            destination,
        })
    }

    /// Writes the option-free twenty-byte header into the front of
    /// `out` with a freshly computed exact checksum, returning the
    /// bytes written.
    ///
    /// The checksum is computed over the written header with the field
    /// zeroed, then stored in the checksum module's big-endian word
    /// order, which is exactly what the parse gate later verifies.
    // CEP:ID: NET-a05
    // CEP:WHAT: Emits the option-free IPv4 header with an exact freshly folded header checksum into a caller buffer.
    // CEP:WHY: design.md 7.2 requires the outbound direction to construct headers with exact checksums; computing through the same kernel the parse gate verifies is what makes emit-then-parse provably consistent (CIV-REQ-001).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(SliceTooShort) for a buffer below twenty bytes; nothing is written on failure.
    // CEP:ASSUMES: The outbound header is option-free (version four, IHL five); the struct's inbound checksum member is ignored here by design.
    // CEP:COST: O(header): one fold pass over twenty bytes plus ten fixed writes.
    // CEP:EVIDENCE: emit-then-parse round trip in test_ipv4_checksum_rejects_corruption; the reply frame in harness NET-b05 and the echo exchange test.
    // CEP:SECURITY: Output buffer is kernel-owned caller memory; the capacity gate precedes every write (CIV-REQ-012).
    pub fn emit_header(&self, out: &mut [u8]) -> Result<usize, NetError> {
        if out.len() < IPV4_MIN_HEADER_LEN {
            return Err(NetError::SliceTooShort {
                needed: IPV4_MIN_HEADER_LEN,
                available: out.len(),
            });
        }
        out[VERSION_IHL_OFF] = (IPV4_VERSION << VERSION_IHL_SHIFT) | IPV4_MIN_IHL;
        out[DSCP_ECN_OFF] = self.dscp_ecn;
        out[TOTAL_LEN_OFF..TOTAL_LEN_OFF + IPV4_U16_FIELD]
            .copy_from_slice(&self.total_length.to_le_bytes());
        out[IDENT_OFF..IDENT_OFF + IPV4_U16_FIELD]
            .copy_from_slice(&self.identification.to_le_bytes());
        out[FLAGS_FRAG_OFF..FLAGS_FRAG_OFF + IPV4_U16_FIELD]
            .copy_from_slice(&self.flags_fragment.to_le_bytes());
        out[TTL_OFF] = self.ttl;
        out[PROTOCOL_OFF] = self.protocol;
        out[CHECKSUM_OFF] = 0;
        out[CHECKSUM_OFF + 1] = 0;
        out[SRC_ADDR_OFF..SRC_ADDR_OFF + IPV4_ADDR_LEN].copy_from_slice(&self.source);
        out[DST_ADDR_OFF..DST_ADDR_OFF + IPV4_ADDR_LEN].copy_from_slice(&self.destination);
        let checksum_value = !checksum::fold(&out[..IPV4_MIN_HEADER_LEN]);
        out[CHECKSUM_OFF..CHECKSUM_OFF + IPV4_U16_FIELD]
            .copy_from_slice(&checksum_value.to_be_bytes());
        Ok(IPV4_MIN_HEADER_LEN)
    }

    /// Emits the header plus `payload` into `out` and returns the
    /// bytes written.
    ///
    /// Fails closed unless the buffer covers the header plus payload
    /// and the header's total-length field exactly equals what is
    /// being written (the outbound containment mirror of the parse
    /// gate: the model never writes a length claim the bytes do not
    /// back).
    // CEP:ID: NET-a06
    // CEP:WHAT: Emits the IPv4 header and payload with the exact checksum, refusing buffers and total-length claims that do not match the bytes written.
    // CEP:WHY: design.md 7.2: outbound datagrams must be self-consistent or the peer's (and this stack's own) parse gate will drop them; the length consistency check is the outbound half of the no-truncation-trust policy (CIV-REQ-001).
    // CEP:STATUS: complete
    // CEP:FAILURE: Err(BadTotalLength) when the total-length field disagrees with header plus payload; Err(SliceTooShort) when the buffer is too small; nothing is written on the capacity failure (the length check runs first).
    // CEP:ASSUMES: The payload is caller-owned validated bytes; the header was produced by compose or mirrors one (options-bearing inbound headers fail the length gate here, documented).
    // CEP:COST: O(header plus payload): one header fold plus one payload copy.
    // CEP:EVIDENCE: emit-then-parse round trips in the IPv4 and echo tests; harness NET-b05 emits and re-parses the reply frame.
    // CEP:SECURITY: The consistency gate keeps untrusted parsed headers from being blindly re-emitted with length claims their bytes do not back (CIV-REQ-012).
    pub fn emit(&self, payload: &[u8], out: &mut [u8]) -> Result<usize, NetError> {
        let total = IPV4_MIN_HEADER_LEN + payload.len();
        if total != self.total_length as usize {
            return Err(NetError::BadTotalLength(self.total_length));
        }
        if out.len() < total {
            return Err(NetError::SliceTooShort {
                needed: total,
                available: out.len(),
            });
        }
        let header_len = self.emit_header(out)?;
        out[header_len..total].copy_from_slice(payload);
        Ok(total)
    }
}
