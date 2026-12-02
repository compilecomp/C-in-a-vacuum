# civ-net integration notes (agent F5)

## Workspace member

Add `source/kernel/civ-net` to the integration workspace members list
(the member entry already exists in this copy's root `Cargo.toml`; that
edit is discarded at integration per the conventions). No dependencies
beyond the workspace package-inheritance keys: the crate is
dependency-free, `no_std`, zero-allocation, and pure functions over
caller-provided slices.

## NET is a NEW Rosetta domain

This crate mints the first NET-domain IDs: `docs/registry.json` gains
the "NET" domain value for the first time (25 entries, append-only;
367 -> 392 in this copy) and the new `docs/functions/NET/` directory
carries the mandated Tier 1 / Tier 2 / Silent Failure Checklist docs.
The integrator's registry merge must carry both the entries and the
new domain; the DOC-FILE bijection gate scans
`docs/functions/<domain>/<ID>.md`, which the new directory satisfies.

## Cross-crate integration points declared but NOT wired

- CEP-142 (NIC driver, design.md 7.1): the driver that hands each
  received frame to these parsers as a slice and consumes the emitted
  outbound headers; the crate holds no rings, DMA, or device state.
  Cited from `src/lib.rs` and `Cargo.toml`.
- CEP-143 (TCP): fragments are refused by rule here (typed
  `Fragmented`); reassembly and the TCP state machine are their own
  future crate. Cited from `src/lib.rs`, `src/error.rs`,
  `src/ipv4.rs`, `src/ethernet.rs`, `src/icmp.rs`,
  `tests/net_tests.rs`, and `Cargo.toml`.
- CEP-144 (IPv6/NDP/DHCP/DNS, socket API): the dispatch gate's
  UnsupportedEtherType arm and the ICMP non-echo refusal are the
  typed seams those layers plug into. Cited from `src/lib.rs`,
  `src/ethernet.rs`, `src/icmp.rs`, `src/arp.rs`, `src/udp.rs`,
  `tests/net_tests.rs`, and `Cargo.toml`.
- CEP-145 (firewall/packet-filter policy engine with the
  access-control crate): consumes the validated addresses, ports, and
  address-resolution pairs this crate certifies; the ARP forged-pair
  residual (only layout is checkable at the codec layer) is that
  engine's problem by design. Cited from `src/lib.rs`, `src/arp.rs`,
  `src/ipv4.rs`, `src/icmp.rs`, `src/udp.rs`, and `Cargo.toml`.

## Deviations and gate notes

- Severity-2 magic-number findings over comment text and numeric
  literals in test constants are the recorded deviation 9 (not
  chased), per the conventions; the cep_lint exit code is 0 with only
  severity-2 findings remaining. Severity 0/1 findings: zero after
  registration and the fixes below.
- Gate fixes made by F5 (source/test edits, CEP discipline kept):
  - clippy 1.100 `manual_is_multiple_of` in `src/checksum.rs` fold
    (odd-tail test): `data.len() % PAIR_BYTES != 0` rewritten to
    `!data.len().is_multiple_of(PAIR_BYTES)`; the reference fold in
    `src/proofs.rs` had the same shape and was rewritten the same way
    when the file was split.
  - ATOMIC-FILE (FV-1 default 400-line bound): `src/proofs.rs` was
    440 lines. Split into `src/proofs.rs` (the checksum kernel and
    the two Ethernet-frame codecs: harnesses NET-b01, NET-b02,
    NET-b04; 253 lines) and `src/proofs_ipv4.rs` (the IPv4 datagram
    and its ICMP control message: harnesses NET-b03, NET-b05; 212
    lines), both `#[cfg(kani)]` and wired in `lib.rs`; exactly five
    harnesses ship, names and unwind bounds unchanged. The lib.rs
    CEP:EVIDENCE line now cites both proof files.
- Kani-shim latent-defect check (the sibling agents' method): scratch
  /tmp crates providing `kani::any`/`kani::assume` plus no-op
  `#[kani::proof]`/`#[kani::unwind]` attribute macros, a temporary
  path dependency, and `RUSTFLAGS="--cfg kani" cargo build -p
  civ-net`; shim and dependency removed afterwards (manifest verified
  byte-identical again). Findings:
  - ONE latent E0603 compile error: `src/proofs.rs` imported
    `ArpLayoutCheck` through `crate::arp` where it is a private
    re-import, not a re-export (invisible to normal builds because
    the module is cfg(kani)-gated; would have broken the central
    cargo kani run). Fix: import from `crate::error`.
  - ONE proof-quality warning: the ARP harness's unsupported-operation
    assertion bound a fresh `operation` shadow instead of comparing
    against the decoded value. Fix: the assertion now checks the arm
    is exactly UnsupportedOp and that the payload echoes the decoded
    operation (a strictly stronger exactness property).
  - After the fixes: 0 errors (only the expected dead-code warnings
    from the stub macro not marking reachability; real Kani marks
    `#[kani::proof]` fns reachable). All gates re-run green on the
    final sources.
- Unwind bounds for the central kani run: NET-b01 = 16,
  NET-b02 = 32, NET-b03 = 64, NET-b04 = 32, NET-b05 = 64.
- Test matrix: `tests/net_tests.rs` (ten scenarios, adversarial-
  dominant, every `NetError` arm constructed and asserted at least
  once; happy paths embedded in the acceptance scenarios). Host-side
  std is test-only and marked in the test header CEP:ASSUMES; the
  code under test is no_std and allocation-free.

## Rosetta registration

- `docs/registry.json`: appended 25 entries (append-only; 367 -> 392)
  - function IDs NET-a01..NET-a10 (the checksum kernel, the ARP,
  IPv4, ICMP, and UDP codecs, and the echo reply transform), test
  witness IDs NET-a11..NET-a20, and proof IDs NET-b01..NET-b05, all
  in the NEW NET domain.
- `docs/functions/NET/<ID>.md`: twenty-five files in the mandated
  Tier 1 / Tier 2 / Silent Failure Checklist format.
- Fragment registry: `fragments/rosetta.json` (25 entries),
  `fragments/proofs.json` (5 entries, result UNVERIFIED pending the
  central cargo kani run), `fragments/smt.json` (5 entries),
  `fragments/tickets.md` (CEP-142/143/144/145), this
  `fragments/integration.md`.
- Post-registration gates: `cargo run -p cep_lint -- source/kernel/civ-net`
  exits 0 (zero severity 0/1 findings); `cargo run -p cep_lint --
  docs/functions` exits 0 (DOC-TIERS and DOC-INQUISITION satisfied by
  the generated tree; the DOC-FILE bijection is globally consistent,
  including the new NET domain).
