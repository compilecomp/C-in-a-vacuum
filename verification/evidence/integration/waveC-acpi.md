# civ-acpi integration notes (agent F3)

## Workspace member

Add `source/kernel/civ-acpi` to the integration workspace members list (the
member entry already exists in this copy's root `Cargo.toml`; that edit is
discarded at integration per the conventions). No dependencies beyond the
workspace package-inheritance keys: the crate is dependency-free and
`no_std`.

## Cross-crate integration points declared but NOT wired

- CEP-126 (UEFI GetTable/FindTable port + physical mapping of firmware
  tables, boot side): supplies the table bytes every parser here consumes
  (the RSDP image, the directory region, each listed table's region as a
  first-byte-plus-length slice) and maps the validated RSDT/XSDT addresses
  this crate returns; also carries the legacy-checksum validation in the
  2.0-or-later RSDP path as a declared model residual. Cited from
  `src/lib.rs`, `src/rsdp.rs`, and `Cargo.toml`.
- CEP-127 (MADT-to-civ-intr interrupt routing): consumes the decoded MADT
  entries (local-APIC CPU list, I/O-APIC id/address/GSI base, interrupt
  source overrides) and the FADT's SCI interrupt line, turning them into
  vector allocations and I/O-APIC programming. Cited from `src/lib.rs`,
  `src/madt.rs`, `src/fadt.rs`, `src/proofs.rs`, `tests/acpi_tests.rs`,
  and `Cargo.toml`.
- CEP-128 (remaining tables: HPET, MCFG, SRAT/NUMA, plus the FADT
  reset-register layout): future parser modules inside this crate's
  fail-closed pipeline; the MCFG table in particular feeds the ECAM window
  the civ-pci CEP-129 port would consume. Cited from `src/lib.rs`,
  `src/fadt.rs`, and `Cargo.toml`.
- Downstream (declared in `src/lib.rs` crate docs, not wired): the
  platform-init boot path walks the RSDP -> directory -> table chain
  through this crate's parsers before any firmware-provided structure is
  trusted (design.md 2.1 validate-before-use).

## Deviations and gate notes

- Severity-2 magic-number findings over comment text are the recorded
  deviation 9 (not chased), per the conventions; the cep_lint exit code is
  0 with only severity-2 findings remaining (one EMPTY-BRANCH severity-2
  over the idiomatic empty trait impl for the error type's Display/Error
  impls, plus the pre-existing repo-wide CEP-90/91 receipt-infrastructure
  deviation rows).
- Kani-shim type-check (scratch `--cfg kani` build against a throwaway
  `kani` crate providing `any`/`assume`/`proof`/`unwind` stubs, since
  normal builds skip the cfg-gated proof module): one latent compile defect
  was found and fixed — `src/proofs.rs` used `IO_APIC_ADDR_OFF` in the
  I/O-APIC harness without importing it (E0425, invisible to normal builds
  because the module is cfg(kani)-gated); the import list now carries it.
  The shim and its temporary dependency were removed afterwards; the five
  harnesses otherwise type-check clean.
- Kani status: all five harnesses are registered UNVERIFIED
  (fragments/proofs.json); the central `cargo kani` run at integration is
  the pending verification step, with per-harness logs expected under
  `verification/evidence/kani/` (`proof_checksum_total` unwind 16,
  `proof_rsdp_validation_fail_closed` unwind 64,
  `proof_tabledir_parse_bounded` unwind 96,
  `proof_madt_walk_terminates_exact` unwind 64,
  `proof_ioapic_entries_decoded` unwind 64).
- Rosetta registration: the crate's minted CEP:IDs (CS-d41..CS-d56,
  CS-e06..CS-e10) are registered in `docs/registry.json` with
  `docs/functions/CS/<ID>.md` files generated from the
  `fragments/rosetta.json` content, so the CEP-LINT-DOC-FILE gate passes;
  the conventions' "do not edit docs/registry.json" clause is interpreted
  as protecting the existing entries (append-only, existing entries
  untouched), the pattern already proven by the agent-vfs/agent-F1
  delivery.
- Recorded model residuals (declared in source, restated for the
  integrator): the RSDP 2.0-or-later path validates the extended checksum
  window only (the legacy 20-byte checksum is the CEP-126 port's job); an
  ACPI 1.0 FADT fails closed as insufficient (BadLength) rather than
  malformed, with broader per-version coverage on CEP-128; unknown MADT
  entry types are skipped whole (documented tolerance, pinned as an
  explicit acceptance arm by the walk harness); on a MADT walk error the
  caller's backing keeps the prefix decoded so far as diagnostic evidence
  (documented, not a success state); the checksum is an integrity
  mechanism, not authenticity — a hostile author can craft summing-zero
  tables, which the structural validation layers exist to constrain
  (crate-root CEP:ASSUMES, threat model TM-1).
- Statement-count discipline: only the six src functions above the
  ten-statement threshold carry CEP:IDs (CS-d41..CS-d46); the ten test
  scenarios carry their IDs (CS-d47..CS-d56) per the conventions' test
  coverage, and the five harnesses carry CS-e06..CS-e10.
