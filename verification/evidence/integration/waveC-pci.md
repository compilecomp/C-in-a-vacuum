# civ-pci integration notes (agent F3)

## Workspace member

Add `source/kernel/civ-pci` to the integration workspace members list (the
member entry already exists in this copy's root `Cargo.toml`; that edit is
discarded at integration per the conventions). No dependencies beyond the
workspace package-inheritance keys: the crate is dependency-free and
`no_std`.

## Cross-crate integration points declared but NOT wired

- CEP-129 (ECAM/port-I/O config-space access port): implements the
  `PciConfig` read trait over real hardware (the ECAM MMIO window sourced
  from MCFG — see the civ-acpi CEP-128 ticket — or the CF8/CFC port),
  owns the BAR size-probe write protocol, and supplies the segment and
  typed-failure handling outside the modeled single-segment bus space.
  Cited from `src/lib.rs`, `src/config.rs`, `src/bar.rs`, `src/msix.rs`,
  the test FakeConfig seams, and `Cargo.toml`.
- CEP-130 (BAR assignment + bridge bus-window programming with civ-pmm):
  consumes the decoded BAR windows (base, size, kind, prefetchable) and
  bridge windows/triples, assigns physical addresses, programs the
  registers through the CEP-129 port, and re-validates read-backs; also
  owns the reserved memory-type-code re-check and the 16-bit-only I/O
  forwarding policy. Cited from `src/lib.rs`, `src/bar.rs`,
  `src/bridge.rs`, `src/config.rs`, `tests/pci_bridge_tests.rs`, and
  `Cargo.toml`.
- CEP-131 (MSI/MSI-X vector programming to civ-intr): consumes the
  validated MSI-X placements (capability decode + table placement proven
  inside the BAR window) and programs vectors, message addresses/data,
  and masks, respecting the decoded function-mask bit. Cited from
  `src/lib.rs`, `src/msix.rs`, `tests/pci_msix_tests.rs`, and
  `Cargo.toml`.
- Downstream (declared in `src/lib.rs` crate docs, not wired): the driver
  framework (design.md 5.1) consumes the registry's records and match
  results; the platform-init enumeration walk (design.md 1.2) drives the
  scan atom over the bus. Hotplug semantics, interrupt routing, PCIe
  extended capabilities above 0xFF, the type-2 CardBus header, and
  multi-segment domains are declared UNDEFINED at this increment.

## Deviations and gate notes

- Severity-2 magic-number findings over comment text (and over the u32/
  u64 type-name substrings the numeric-literal pattern matches) are the
  recorded deviation 9 (not chased), per the conventions; the cep_lint
  exit code is 0 with only severity-2 findings remaining (one EMPTY-BRANCH
  severity-2 over the idiomatic empty trait impl for the error type's
  Display impl, plus the pre-existing repo-wide CEP-90/91
  receipt-infrastructure deviation rows).
- Test-matrix split performed to satisfy the cep_lint ATOMIC-FILE CC
  bound, with zero scenario or assertion changes: the delivered
  `tests/pci_tests.rs` (1120 lines after formatting, over the 800-line CC
  bound) was split into five domain files — `tests/pci_tests.rs` (the
  config-space seam, presence, and scan scenarios, CS-d88/CS-d89),
  `tests/pci_bar_tests.rs` (CS-d90..CS-d92), `tests/pci_bridge_tests.rs`
  (CS-d93/CS-d94), `tests/pci_msix_tests.rs` (CS-d95/CS-d96), and
  `tests/pci_registry_tests.rs` (CS-d97). All ten scenarios pass
  unchanged (names, CEP blocks, and bodies preserved; the recently
  repaired FakeConfig::set replace-on-write semantics, the
  install_present_function header dword at 0x0C, and the
  PREFETCH_BASE_EXPECTED masked-base assertion are intact). The FakeConfig
  backend is duplicated in `tests/pci_tests.rs` and
  `tests/pci_msix_tests.rs` (each test file is its own crate; a shared
  module was avoided to keep every file self-contained and to dodge
  cargo's auto-discovery of flat `tests/*.rs` helper files as extra test
  targets); the two copies are identical apart from the walk-specific
  CEP:EVIDENCE/CEP:WHY wording. Every source CEP:EVIDENCE citation was
  updated to point at the file that now carries its matrix.
- clippy `-D warnings` repairs (no behavior change): the five
  `x % y != 0` / `x % y == 0` sites moved to `is_multiple_of`
  (`validate_word_offset`, `validate_dword_offset`,
  `find_msix`'s two pointer gates, `decode_bar`'s alignment check, and
  the FakeConfig `read_u16` half-selector); the test file dropped eight
  dead constants, four unused imports, one unneeded `mut`, one
  `assert_eq!(.., false)` became `assert!(!..)`, and one `.clone()` on a
  Copy record became a dereference. One doc-link fix in `src/lib.rs`
  (`CapLoopDetected` -> `PciError::CapLoopDetected`) so `cargo doc` emits
  zero warnings; one error-variant doc comment reworded ("unimplemented"
  -> "an absent window or a forged answer") to clear the
  PLACEHOLDER-COMMENT severity-1 finding.
- Kani-shim type-check (scratch `--cfg kani` build against a throwaway
  `kani` crate providing `any`/`assume`/`proof`/`unwind` stubs, since
  normal builds skip the cfg-gated proof module): all five harnesses
  type-check clean — no latent defects found. The shim and its temporary
  dependency were removed afterwards.
- Kani status: all five harnesses are registered UNVERIFIED
  (fragments/proofs.json); the central `cargo kani` run at integration is
  the pending verification step, with per-harness logs expected under
  `verification/evidence/kani/` (`proof_presence_classification_total`
  unwind 8, `proof_bar_size_decode_exact` unwind 10,
  `proof_bridge_window_containment` unwind 8, `proof_msix_table_fits_bar`
  unwind 10, `proof_registry_bdf_unique` unwind 28).
- Rosetta registration: the crate's minted CEP:IDs (CS-d81..CS-d97,
  CS-e11..CS-e15) were appended to `docs/registry.json` (append-only;
  existing entries untouched) and their `docs/functions/CS/<ID>.md` files
  generated from the `fragments/rosetta.json` content, so the
  CEP-LINT-DOC-FILE gate passes (the agent-vfs/agent-F1 append pattern).
- Recorded model residuals (declared in source, restated for the
  integrator): the model performs no config writes (the BAR size-probe
  write protocol is the CEP-129 port's, whose read-backs then arrive as
  values); the reserved memory-type code 01b classifies Memory32 and the
  assignment layer (CEP-130) must re-check it; the 16-bit-only I/O
  forwarding policy is folded into the closed-window decode with the
  allocator policy deferred; a BAR slot list longer than the header window
  is a caller error (BadOffset) and unimplemented BARs are a rejection by
  documented strictness (the caller filters them before probing); the
  registry is caller-backed with a full-store rejection rather than
  growth; the scan surfaces the function-zero multi-function flag for
  every function and the caller applies the probe policy (crate-root
  CEP:ASSUMES, threat models TM-1/TM-2).
- Statement-count discipline: only the seven src functions above the
  ten-statement threshold carry CEP:IDs (CS-d81..CS-d87); the ten test
  scenarios carry CS-d88..CS-d97, and the five harnesses carry
  CS-e11..CS-e15.
