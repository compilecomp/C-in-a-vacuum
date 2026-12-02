// CEP:FILE: source/kernel/civ-net/src/lib.rs
// CEP:WHAT: Crate root for the CIV network packet codec and validation model (design.md 7.2 protocol stack, 7.3 anti-spoofing validation): module wiring for the one's-complement checksum kernel, the Ethernet, ARP, IPv4, ICMP echo, and UDP codecs, the typed error taxonomy, and the Kani harnesses.
// CEP:WHY: design.md 7.2 lists Ethernet, ARP, IPv4, ICMP, and UDP as protocol-stack components and design.md 7.3 makes anti-spoofing validation a security component; wiring the fail-closed codecs behind one no_std, allocation-free surface gives the future NIC-facing dispatcher a single proof-backed unit whose every inbound byte is validated before any decoded field is trusted (CIV-REQ-001, CIV-REQ-002, CIV-REQ-012), while the NIC device driver that produces the packet slices stays a declared integration boundary (ticket CEP-142, design.md 7.1).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CEP-143
// CEP:TICKET: CEP-144
// CEP:FAILURE: none; module wiring only, no runtime failure paths of its own.
// CEP:ASSUMES: Every packet byte is untrusted input supplied in caller slices (threat model TM-1: malicious device or network input); the crate holds no buffers, no rings, and no device state, and every outbound write goes into a caller-provided output slice; the modeled stack increment is Ethernet, ARP, IPv4, ICMP echo, and UDP only (TCP is ticket CEP-143, IPv6/NDP/DHCP/DNS are ticket CEP-144, the firewall and packet-filter consumption is ticket CEP-145).
// CEP:COST: compile-time wiring only; no runtime instructions beyond the referenced modules.
// CEP:EVIDENCE: cargo test -p civ-net (tests/net_tests.rs); cargo kani -p civ-net per harness (src/proofs.rs and src/proofs_ipv4.rs); registry entries in docs/registry.json and fragments/proofs.json.
// CEP:SECURITY: The subsystem is the kernel's inbound packet validation gate (design.md 7.2, 7.3; CIV-REQ-012): every API treats packet bytes as hostile and fails closed; no decoded field is disclosed beyond the caller's own slices (CIV-REQ-009).
//! CIV network packet codec and validation model (design.md 7.2, 7.3).
//!
//! A hardware-free, host-testable model of the kernel's inbound packet
//! validation path and outbound header construction. It has five codecs
//! (Ethernet II, ARP for Ethernet/IPv4, IPv4, ICMP echo, UDP) over one
//! one's-complement checksum kernel ([`checksum`]). The NIC device
//! driver, RX/TX rings, DMA buffers, and RSS that produce the packet
//! slices are a documented integration point, not code in this crate
//! (ticket CEP-142); every byte this crate sees is untrusted
//! (threat model TM-1).
//!
//! # Model byte order
//!
//! The crate's field codecs are declared little-endian for value fields
//! (the model's host order on the CIV x86-64 target): every u16/u32
//! header value (EtherType, ARP fields, IPv4 lengths and identifiers,
//! ICMP identifier and sequence, UDP ports and length) is written and
//! read little-endian at named offset constants. Checksum fields are the
//! one exception and are stored in the checksum module's big-endian word
//! order: the one's-complement sum folds big-endian u16 pairs, so the
//! checksum word itself lives in that domain, which is what makes the
//! classic whole-message verification identity (the folded sum of a
//! message carrying its correct checksum is all-ones) hold exactly.
//! Byte-array fields (MAC and IPv4 addresses) are opaque byte sequences
//! with no order.
//!
//! # Containment policy
//!
//! No length field is ever trusted to extend the bytes actually handed
//! over. The IPv4 total length must be at least the header length
//! (itself derived from the validated IHL) and at most the slice
//! length; the UDP length must be at least the UDP header and at most
//! the remaining slice after the IPv4 header; the ARP frame must be
//! exactly the fixed twenty-eight-byte Ethernet/IPv4 layout. Declared
//! lengths below their minima, beyond the slice, or off-layout fail
//! closed with typed errors, and the payload handed back never extends
//! past the caller's slice.
//!
//! # Failure policy
//!
//! Every fallible operation returns a typed [`NetError`]; there is no
//! panic path, no `unwrap`, and no allocation anywhere in the crate.
//! Unknown protocol values (an EtherType outside IPv4 and ARP, an IPv4
//! protocol outside ICMP and UDP, an ARP operation outside request and
//! reply, an ICMP type outside echo request and reply) are typed
//! rejections or typed classifications, never silent acceptance; IPv4
//! fragments (a nonzero offset or the more-fragments flag) are rejected
//! because reassembly is ticket CEP-143.
//!
//! # Known subset (design.md 0.3)
//!
//! Implemented design.md 7.2 surfaces: the Ethernet II header codec
//! with typed EtherType classification, the ARP Ethernet/IPv4 frame
//! codec, the IPv4 header codec with containment and checksum gates,
//! the ICMP echo codec with the request-to-reply transform, the UDP
//! datagram codec with pseudo-header checksum computation, and the
//! shared one's-complement checksum kernel. UNDEFINED at this
//! increment, declared rather than silently assumed: the NIC device
//! driver, RX/TX rings, DMA, and RSS (design.md 7.1; ticket CEP-142),
//! TCP in full (state machine, segmentation, reassembly; ticket
//! CEP-143), IPv6, ICMPv6, Neighbor Discovery, DHCP, DNS, routing,
//! multicast, and the socket API (ticket CEP-144), and the firewall,
//! packet-filter, connection-tracking, and network-namespace
//! consumption of the validated fields (design.md 7.3; ticket
//! CEP-145).
//!
//! # Integration points
//!
//! Depends on: nothing at this increment. Declared future dependency:
//! the NIC driver of ticket CEP-142, which will hand each received
//! frame to these parsers as a slice and consume the emitted outbound
//! headers. Depended on by: the firewall and packet-filter policy
//! engine (ticket CEP-145), which consumes the validated source and
//! destination addresses this crate certifies, and every transport
//! consumer (UDP and the future TCP model of ticket CEP-143).
//!
//! # Concurrency
//!
//! The crate is pure functions and plain data: no interior mutability,
//! no locks, no threads, and every type is `Copy`. All functions are
//! total over their input domains or return typed errors; cross-CPU
//! use needs no synchronization contract because there is no shared
//! state (design.md 3.5 obligations are vacuously discharged).
#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod arp;
pub mod checksum;
pub mod error;
pub mod ethernet;
pub mod icmp;
pub mod ipv4;
pub mod udp;

#[cfg(kani)]
mod proofs;

#[cfg(kani)]
mod proofs_ipv4;

pub use arp::{ArpFrame, ArpOperation};
pub use error::{ArpLayoutCheck, NetError};
pub use ethernet::{EtherType, EthernetHeader};
pub use icmp::{EchoKind, IcmpEcho};
pub use ipv4::Ipv4Header;
pub use udp::UdpDatagram;
