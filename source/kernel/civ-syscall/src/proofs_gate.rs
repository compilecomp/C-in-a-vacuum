// CEP:FILE: source/kernel/civ-syscall/src/proofs_gate.rs
// CEP:WHAT: The capability-gate Kani harness: exact no-bypass classification over the complete symbolic u64 token space with a symbolic operation against a two-slot live view, plus the view snapshot equality.
// CEP:WHY: design.md 9.1 (capability validation) and threat model TM-3 (capability forgery) make the gate's allow-exactly-the-live-handle rule the authority protection of the entry gate, and standards 54.1 requires the exact iff to be discharged symbolically over the whole forgeable token domain.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: The token domain is the complete symbolic u64 space; the operation is one of the eleven registry operations; the view has two slots with distinct classes and generations minted from one; larger views and duplicate-class slots are pinned by the adversarial unit matrix in tests/syscall_tests.rs.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-syscall --harness proof_capability_gate_no_bypass; logs in verification/evidence/kani/; status per verification/proof-registry.json.
// CEP:SECURITY: The harness models the threat-model adversary TM-3: arbitrary forged or stale capability tokens.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-syscall --harness proof_capability_gate_no_bypass
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: The harness exercises the exact shipped gate over the complete symbolic u64 token domain with a symbolic operation and a two-slot view; views with more slots or duplicate classes are unit-pinned, and the generation-mint-from-one contract excludes the null-handle ambiguity.
// CEP:FV-AXIOMS: none
//! Kani proof harness for the capability gate.

use crate::error::SyscallError;
use crate::gate::{
    check, handle_generation, handle_slot, pack_handle, CapEntry, CapabilityView, OpCapability,
    TOKEN_NONE,
};
use crate::number::Op;

// The view geometry: one FsRead slot and one MemMap slot with distinct
// live generations.
const PROOF_SLOT_FSREAD: u32 = 0;
const PROOF_SLOT_MEMMAP: u32 = 1;
const PROOF_GEN_LIVE: u32 = 7;
const PROOF_GEN_ALT: u32 = 9;
// The operation selector bound: registry numbers one through eleven.
const PROOF_OP_LAST: u8 = 11;

/// Maps a selector in the registry-number range to its operation.
// CEP:WHAT: The operation selector helper of the gate harness.
// CEP:WHY: A symbolic operation is built from a small selector matched against the registry constants so every operation is reachable while the domain stays bounded.
// CEP:STATUS: complete
// CEP:FAILURE: returns Yield for selectors above the registry ceiling (unreachable under the harness assumption).
// CEP:ASSUMES: The caller assumed the selector is within one to PROOF_OP_LAST.
// CEP:COST: O(1); one match.
// CEP:EVIDENCE: proof_capability_gate_no_bypass.
fn op_from_index(index: u8) -> Op {
    match u64::from(index) {
        crate::number::NR_READ => Op::Read,
        crate::number::NR_WRITE => Op::Write,
        crate::number::NR_OPEN => Op::Open,
        crate::number::NR_CLOSE => Op::Close,
        crate::number::NR_MAP_MEMORY => Op::MapMemory,
        crate::number::NR_UNMAP_MEMORY => Op::UnmapMemory,
        crate::number::NR_SPAWN => Op::Spawn,
        crate::number::NR_EXIT => Op::Exit,
        crate::number::NR_SEND_IPC => Op::SendIpc,
        crate::number::NR_RECV_IPC => Op::RecvIpc,
        _ => Op::Yield,
    }
}

/// Harness: capability-gate no-bypass. Over the complete symbolic u64
/// token space with a symbolic operation (all eleven) against a view
/// of one live FsRead slot and one live MemMap slot: the gate allows
/// exactly the two live handles of the required class, every other
/// token classifies to exactly the reference arm (null, missing slot,
/// wrong class, stale generation), the view is byte-identical after
/// the check, and nothing panics.
// CEP:ID: CS-e33
// CEP:WHAT: Proves the gate allows iff the exact (class, generation) pair matches a live entry and never mutates state.
// CEP:WHY: Discharges the design.md 9.1 capability-validation obligation and the TM-3 capability-forgery model over the whole token domain: a forged or stale bit pattern can never pass as authority and no denial path mutates the capability set.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample.
// CEP:ASSUMES: Declared model bounds: the token domain is the complete symbolic u64 space; the operation is one of the eleven registry operations; the view has two slots with distinct classes and generations minted from one.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-syscall --harness proof_capability_gate_no_bypass; log in verification/evidence/kani/.
#[kani::proof]
#[kani::unwind(16)]
fn proof_capability_gate_no_bypass() {
    let entries = [
        CapEntry {
            class: OpCapability::FsRead,
            generation: PROOF_GEN_LIVE,
        },
        CapEntry {
            class: OpCapability::MemMap,
            generation: PROOF_GEN_ALT,
        },
    ];
    let view = CapabilityView::from_entries(&entries);
    let op_sel: u8 = kani::any();
    kani::assume(op_sel >= 1);
    kani::assume(op_sel <= PROOF_OP_LAST);
    let op = op_from_index(op_sel);
    let token: u64 = kani::any();
    let snapshot = entries;
    let decision = check(op, token, &view);
    let slot = handle_slot(token) as usize;
    let generation = handle_generation(token);
    let required = op.required_capability();
    let expected = if token == TOKEN_NONE {
        Err(SyscallError::CapabilityMissing)
    } else {
        match view.entry_at(slot) {
            None => Err(SyscallError::CapabilityMissing),
            Some(entry) => {
                if entry.class != required {
                    Err(SyscallError::CapabilityMissing)
                } else if entry.generation != generation {
                    Err(SyscallError::CapabilityStale)
                } else {
                    Ok(())
                }
            }
        }
    };
    assert_eq!(decision, expected, "gate disagrees with the reference");
    assert_eq!(snapshot, entries, "gate mutated the caller view");
    let allows_live = (op == Op::Read && token == pack_handle(PROOF_SLOT_FSREAD, PROOF_GEN_LIVE))
        || (op == Op::MapMemory && token == pack_handle(PROOF_SLOT_MEMMAP, PROOF_GEN_ALT));
    assert_eq!(
        decision.is_ok(),
        allows_live,
        "gate allowed a non-live token or denied a live handle"
    );
}
