# civ-syscall integration notes (agent W3-8)

## Workspace member

Add `source/kernel/civ-syscall` to the integration workspace members list
(the member entry already exists in this copy's root `Cargo.toml`; that
edit is discarded at integration per the conventions). No dependencies
beyond the workspace package-inheritance keys: the crate is
dependency-free and `no_std`.

## Cross-crate integration points declared but NOT wired

- CEP-146 (ring-0 entry port, hardware): produces the `CallerArgs` word
  window (number, a0..a3, word count) and the presented capability token
  from the SYSCALL register set; owns the per-platform values of the
  modeled address-window constants (`USER_TOP`, `KERNEL_BASE` are
  x86-64 canonical values here). Cited from `src/lib.rs`,
  `src/args.rs`, and `Cargo.toml`.
- CEP-147 (real kernel-op backing): consumes `SyscallOutcome`; supplies
  the fd validity delegate (`fn(u64) -> bool`, the civ-vfs descriptor
  lookup) consumed by `args::validate`/`dispatch`, and the
  caller-scoped `CapabilityView` (the civ-proc process capability
  table, design.md 3.2) consumed by `gate::check`/`dispatch`. The
  modeled constants (`MODEL_OPEN_FD`, `MODEL_SPAWN_PID`) and the
  echoed counts are the exact wiring surface; the raw IPC channel word
  and the Open flags word are passed through unvalidated by documented
  model contract and become integration validation. The audit counter
  export to the design.md 9.2 audit-record pipeline is part of this
  ticket. Cited from `src/dispatch.rs`, `src/gate.rs`, `src/args.rs`,
  `src/lib.rs`, and `Cargo.toml`.
- CEP-148 (ABI versioning and compatibility policy): owns every change
  to the stable contracts this crate ships (number registry, arity
  table, errno block, alignment and page-shape model contracts). Cited
  from `src/number.rs`, `src/errno.rs`, `src/args.rs`, `src/lib.rs`,
  and `Cargo.toml`.
- Downstream (declared in `src/lib.rs` Integration points, not wired):
  the user runtime (design.md 12.1) and every user-space API surface
  (design.md 12.4) bind to the errno block through `errno.rs`;
  variable-arity syscalls beyond the modeled four-word window,
  multiplexed flags grammars, and multi-CPU dispatch serialization and
  audit locking (design.md 3.5) are declared UNDEFINED at this
  increment.

## Deviations and gate notes

- Severity-2 magic-number findings over comment text (and over the
  u8/u16/u32/u64 type-name substrings the numeric-literal pattern
  matches) are the recorded deviation 9 (not chased), per the
  conventions; the `cargo run -p cep_lint -- source/kernel/civ-syscall`
  exit code is 0 with only severity-2 findings remaining.
- Proof-module split performed to satisfy the cep_lint ATOMIC-FILE
  bound (FV-1 default limit 400 lines) with zero harness changes: the
  harnesses live in `src/proofs.rs` (dispatch totality, plus the
  shared rejecting fd delegate), `src/proofs_args.rs` (pointer/length
  exactness), `src/proofs_gate.rs` (gate no-bypass),
  `src/proofs_errno.rs` (errno injectivity), and `src/proofs_audit.rs`
  (audit saturation, plus its request-fixture builder); each module is
  `#[cfg(kani)]` and wired in `src/lib.rs`.
- The cfg(kani) proof modules were typechecked with a scratch
  kani-intrinsic shim (RUSTFLAGS `--cfg kani` plus a throwaway `kani`
  crate with `any`/`assume` stubs and no-op `proof`/`unwind` attribute
  macros; the shim and its temporary dependency were removed
  afterwards, and all gates were re-run clean). One latent defect was
  found and fixed this way: an unused proof constant
  (`PROOF_VIEW_LEN`) that would have warned in the central run; its
  harness comment now names the two-slot bound in prose. The remaining
  `--cfg kani` build diagnostics are dead-code warnings inherent to
  the no-op shim (the real `#[kani::proof]` marks harnesses as entry
  points); there are zero errors.
- Rosetta registration: the crate's minted CEP:IDs (CS-d241..CS-d252
  function and fixture IDs, CS-e31..CS-e35 proof IDs) were appended to
  `docs/registry.json` and their `docs/functions/CS/<ID>.md` files
  generated from the `fragments/rosetta.json` content (the
  agent-vfs/agent-F1 finishing pattern), so the CEP-LINT-DOC-FILE,
  DOC-TIERS, and DOC-INQUISITION gates pass; existing registry entries
  are untouched, only appended, and the registry and doc tree stay in
  exact agreement.
- Kani status: all five harnesses are registered UNVERIFIED; the
  central `cargo kani` run at integration is the pending verification
  step, with per-harness logs expected under
  `verification/evidence/kani/` (`proof_dispatch_unknown_total`
  unwind 8, `proof_pointer_length_validation_exact` unwind 12,
  `proof_capability_gate_no_bypass` unwind 16,
  `proof_errno_mapping_injective` unwind 12,
  `proof_audit_counter_saturates` unwind 48).
- Recorded model residuals (declared in source, restated here for the
  integrator): the errno identity is per error class, not per error
  value (the UnknownNumber payload shares one errno by documented ABI
  contract); the audit counters saturate and hold at u32::MAX (a stuck
  maximum is the documented policy, never a wrap); the capability
  handle space is 32-bit slot plus 32-bit generation, and the
  generation-mint-from-one contract of the process-manager table
  (design.md 3.2) is what keeps the null token from aliasing a live
  handle; the address window and alignment contracts are model
  constants owned by CEP-146/CEP-148, not measured platform facts; a
  caller that guesses the exact live (slot, generation) of an occupied
  capability slot is indistinguishable from a holder within the
  modeled encoding (TM-3 registry entry scope).
