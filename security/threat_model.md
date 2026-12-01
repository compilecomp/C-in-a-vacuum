// CEP:FILE: security/threat_model.md
// CEP:WHAT: Initial threat model registry entry for the CIV kernel foundation.
// CEP:WHY: design.md 9.6 requires every security property to identify attacker, capability, target, and residual risk before implementation.
// CEP:CLASS: CC
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CIV-1
// CEP:FAILURE: none; document only.
// CEP:ASSUMES: none; document only.
// CEP:COST: cold; document maintenance only.
// CEP:EVIDENCE: review by 10-agent vote, verification/evidence/.
// CEP:SECURITY: This document is normative for all kernel foundation modules.

# CIV Threat Model Registry

Per design.md section 9.6, every security property identifies: attacker, capability,
target, attack surface, required protection, assumptions, verification technique,
and residual risk. Entries are versioned; a change to any field is a registry update.

## TM-1: Malicious or buggy device input

| Field | Value |
|---|---|
| Attacker | Device with DMA or interrupt path, or hostile peripheral firmware |
| Capability | Inject arbitrary byte sequences into structures the kernel parses |
| Target | Physical memory allocator metadata; capability table slots |
| Attack surface | Frame allocator `free` path; capability index decoding |
| Required protection | Reject indices outside the initialized frame range; reject slot indices outside the table |
| Assumptions | The allocator bitmap backing store is kernel-owned memory |
| Verification technique | Kani bounded model checking of index arithmetic; adversarial unit tests per standards 61.4 |
| Residual risk | Attacks outside the modeled input bounds are excluded from proofs; documented per proof |

## TM-2: Malicious caller with invalid arguments

| Field | Value |
|---|---|
| Attacker | Kernel-internal caller passing out-of-range or stale handles |
| Capability | Call allocator or capability-table APIs with arbitrary arguments |
| Target | Frame double-free; capability escalation by re-deriving unattenuated rights |
| Attack surface | All public API entry points of `civ-pmm` and `civ-capability` |
| Required protection | Total functions returning typed errors; no panic on any input; attenuation-only derivation |
| Assumptions | None; inputs are treated as untrusted |
| Verification technique | Kani proof of panic freedom over symbolic arguments (free target: full u64 range; frame counts bounded per harness with unit tests covering the bound edges); adversarial unit tests per standards 61.4 |
| Residual risk | None within the modeled ranges; the unbounded frame-count range is the declared FV-1 refinement gap (unit test test_new_rejects_overflow_base covers the window-top edge) |

## TM-3: Capability forgery

| Field | Value |
|---|---|
| Attacker | Code holding an arbitrary 64-bit value attempting to use it as a capability handle, or a process presenting a handle exported to another process |
| Capability | Present any bit pattern to `CapabilityTable::lookup`, or present a foreign process's exported handle |
| Target | Capability integrity (design.md 21: Capability integrity) |
| Attack surface | `lookup`, `derive`, `revoke`, `revoke_subtree`; `civ-proc` `export_handle`/`import_handle` |
| Required protection | Handles encode slot index plus generation; stale generation fails closed; derived rights are a subset of parent rights; subtree revocation closes every derivation; a handle exported under one process's salt decodes to a different handle value under any other process's salt |
| Assumptions | The generation counter advances only through the table's checked operations within one table instance; it is u32 and wrapping; handle salts are nonzero kernel entropy secret to the kernel and the owning process |
| Verification technique | Kani: attenuation monotonicity, revocation-closes-access, fail-closed lookup over the full handle space, cascade closure, free-list integrity, process-lifecycle totality, and salt isolation by exact XOR cancellation (results UNVERIFIED until recorded runs) |
| Residual risk | (1) Handle guessing across process boundaries is mitigated at the encoding level by the process manager's per-process handle-salt isolation (civ-proc export/import, exact XOR-cancellation proof CS-c13); the remaining scope is the hardware RNG that seeds salts (design.md 1.1.26, UNDEFINED) and per-process capability slot windows; tracked as CIV-3 (narrowed). (2) Generation wrap: after 2^32 revocations of one slot, the wrapping counter can alias a pre-wrap handle with generation 0 against a reallocated slot; outside the modeled lifetime, recorded here and in the crate invariants. (3) Cascading revocation is implemented (ticket CIV-5 closed): revoke_subtree invalidates the root and every transitive derivation; the batched discovery variant is ticket CEP-16. (4) Lookup is not constant time with respect to the handle (documented API contract; cache-footprint residual deferred under CIV-3). |

## Residual-risk registry

| ID | Description | Ticket |
|---|---|---|
| CIV-1 | Verification tree population in progress: Kani proofs are UNVERIFIED until a recorded cargo kani run exists; tracked as the verification-tree ticket cited by threat-model and README headers | CIV-1 |
| CIV-2 (superseded by CIV-3's narrowed scope) | Capability handle entropy: encoding-level isolation landed with civ-proc (exact XOR-cancellation proof); the hardware RNG that seeds salts (design.md 1.1.26) and per-process capability slot windows remain | CIV-3 |
| CEP-90 | Per-commit Hunt Receipt infrastructure (standards 65) requires a CI runner with a signing key | CEP-90 |
| CIV-4 | PMC-backed benchmark receipts (standards 69) require isolated, frequency-locked hardware | CEP-91 |
| CIV-5 (closed) | Cascading revocation implemented as CapabilityTable::revoke_subtree with caller-scratch worklist; closure pinned by Kani harness CS-b05 and the cascade test matrix | CIV-5 |
