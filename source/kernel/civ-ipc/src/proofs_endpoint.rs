// CEP:FILE: source/kernel/civ-ipc/src/proofs_endpoint.rs
// CEP:WHAT: The endpoint-identity Kani harnesses for the IPC model: endpoint generation isolation over the full symbolic u64 identifier space against an independent classifier, and the capability gate's exact iff-condition with no-loss denials and revocation closure (the queue-semantics harnesses live in proofs.rs).
// CEP:WHY: design.md 9.1 and threat model TM-2/TM-3 make unforgeable endpoints and default-deny gating mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source with the full symbolic identifier word space, not review comments.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: a four-slot registry holding the live, renewed, revoked, and vacant slot states, the full symbolic u64 token space (exhaustive over the forged/stale/revoked/live classification), one symbolic revoke of the bound send endpoint, queue capacity one, and the shared symbolic message builder from proofs.rs; the slot-state oracle reads the registry backing through the in-crate pub(crate) field path while the operations under proof are public API.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-ipc --harness <name>; per-harness logs in verification/evidence/kani/ at integration; status per the proof registry.
// CEP:SECURITY: Harnesses model the adversarial caller and capability forger (TM-2: arbitrary tokens; TM-3: arbitrary raw identifier words) with kani::any over the full u64 identifier space.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-ipc --harness proof_<name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: one registry shape (four slots in the four lifecycle states) with the full symbolic u64 word space, which is exhaustive over the classification; multi-revocation histories beyond one cycle are covered by the unit matrix. Unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the adversarial unit matrix in tests/ipc_tests.rs.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for endpoint identity and the capability gate.
//!
//! Generation isolation and gate enforcement live here; every
//! harness runs against the shipped source with bounds declared per
//! harness and registered in the proof registry.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::endpoint::{
    EndpointClass, EndpointId, EndpointRegistry, EndpointSlot, SlotState, GENERATION_MASK,
    GENERATION_SHIFT, INDEX_MASK, RESERVED_SHIFT,
};
use crate::error::IpcError;
use crate::gate::Channel;
use crate::message::Message;
use crate::proofs::symbolic_message;

/// Registry slot count for the classification and gate harnesses.
const PROOF_REGISTRY_SLOTS: usize = 4;
/// Queue capacity for the gate harness.
const PROOF_GATE_CAPACITY: usize = 1;
/// One queued message (pending witness).
const ONE_PENDING: usize = 1;
/// No queued message (pending witness).
const NO_PENDING: usize = 0;

/// Independently classifies a raw identifier word against the slot array.
///
/// The decoder recomputes the classification from the raw word and
/// the slot state with its own arithmetic (truncation and masking
/// against the same published encoding constants), so the harness
/// oracle does not reuse the registry's own resolution path.
// CEP:ID: CS-d290
// CEP:WHAT: Decodes a raw identifier word and classifies it against the slot array with arithmetic independent of the registry's resolution path.
// CEP:WHY: The generation-isolation harness needs an oracle whose agreement with lookup is the proven property; sharing the implementation would prove nothing.
// CEP:STATUS: complete
// CEP:FAILURE: none; total over every raw word and slot-array shape in the model.
// CEP:ASSUMES: The slot array is the registry's live backing (read through the in-crate field path); the encoding constants are the published contract.
// CEP:COST: O(1); two decodes, one bounds test, one state match, one generation compare.
// CEP:EVIDENCE: proof_endpoint_generation_isolation and proof_capability_gate_enforced.
fn classify(raw: u64, slots: &[EndpointSlot]) -> Result<EndpointClass, IpcError> {
    let reserved = (raw >> RESERVED_SHIFT) as u16;
    let index = (raw & INDEX_MASK) as usize;
    if reserved != 0 || index >= slots.len() {
        return Err(IpcError::EndpointForged);
    }
    let slot = &slots[index];
    let generation = ((raw & GENERATION_MASK) >> GENERATION_SHIFT) as u16;
    match slot.state {
        SlotState::Vacant => Err(IpcError::EndpointForged),
        SlotState::Revoked => Err(IpcError::EndpointRevoked),
        SlotState::Active => {
            if slot.generation == generation {
                Ok(slot.class)
            } else {
                Err(IpcError::EndpointStale)
            }
        }
    }
}

/// Harness: endpoint generation isolation. Over the full symbolic
/// u64 identifier space (every index, generation, and reserved-bit
/// combination) against a registry holding one live, one renewed
/// (stale-class), one revoked, and one vacant slot, lookup agrees
/// with the independent classifier exactly: resolution succeeds iff
/// the index is in bounds, the reserved bits are zero, the slot is
/// active, and the generation matches; otherwise the exact
/// forged/stale/revoked arm. Revoking the live endpoint turns its
/// still-held identifier into `EndpointRevoked`, and re-minting the
/// slot turns it into `EndpointStale`.
// CEP:ID: CS-e37
// CEP:WHAT: Proves the packed identifier space resolves exactly iff index, reserved bits, state, and generation all match a live slot, and that revoke-then-re-mint closes outstanding identifiers.
// CEP:WHY: Discharges the design.md 9.1 capability-validation and TM-3 unforgeability obligation: no raw word outside the exact live encoding authorizes anything, and revocation is total.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: four slots in the states active/stale-renewed/revoked/vacant, the full symbolic u64 word space (exhaustive over the classification), one deterministic revoke-and-re-mint cycle after the symbolic phase; lookup takes the shared reference so mutation is excluded by the type system and determinism is asserted by a second resolution; unwind eight.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-ipc --harness proof_endpoint_generation_isolation; log in verification/evidence/kani/ at integration.
#[kani::proof]
#[kani::unwind(8)]
fn proof_endpoint_generation_isolation() {
    let mut backing = [EndpointSlot::vacant(); PROOF_REGISTRY_SLOTS];
    let mut registry = EndpointRegistry::new(&mut backing).unwrap();
    let live_id = registry.create(EndpointClass::Send).unwrap();
    let stale_id = registry.create(EndpointClass::Receive).unwrap();
    registry.revoke(stale_id).unwrap();
    let renewed_id = registry.create(EndpointClass::Send).unwrap();
    let revoked_id = registry.create(EndpointClass::Receive).unwrap();
    registry.revoke(revoked_id).unwrap();
    assert_eq!(live_id.index() as usize, 0, "first mint took slot zero");
    assert_eq!(
        renewed_id.index(),
        stale_id.index(),
        "renewal did not reuse the revoked slot"
    );
    assert_eq!(
        renewed_id.generation(),
        stale_id.generation() + 1,
        "renewal did not advance the generation"
    );
    assert_eq!(registry.lookup(stale_id), Err(IpcError::EndpointStale));
    assert_eq!(registry.lookup(revoked_id), Err(IpcError::EndpointRevoked));
    let raw: u64 = kani::any();
    let candidate = EndpointId::from_raw(raw);
    let expected = classify(raw, registry.slots);
    assert_eq!(
        registry.lookup(candidate),
        expected,
        "resolution disagrees with the independent classifier"
    );
    assert_eq!(
        registry.lookup(candidate),
        expected,
        "resolution is not deterministic across repeated lookups"
    );
    registry.revoke(live_id).unwrap();
    assert_eq!(
        registry.lookup(live_id),
        Err(IpcError::EndpointRevoked),
        "revocation left a live identifier resolving"
    );
    let re_minted = registry.create(EndpointClass::Send).unwrap();
    assert_eq!(re_minted.index(), live_id.index());
    assert_eq!(
        registry.lookup(live_id),
        Err(IpcError::EndpointStale),
        "re-minting left a revoked identifier resolving"
    );
}

/// Harness: capability gate enforced. Over the full symbolic u64
/// token space on both channel ends: a send succeeds (or answers
/// `QueueFull`) exactly when the token is the exact bound send
/// endpoint of the send class in the live registry; every other
/// token yields the exact typed denial (the resolution error, or
/// `SendDenied`/`RecvDenied`) with the message returned intact and
/// occupancy and registry state unchanged. Revoking the bound send
/// endpoint mid-stream closes it for the still-equal token
/// (`EndpointRevoked`), and re-resolution after the attempt
/// reproduces the same classification.
// CEP:ID: CS-e39
// CEP:WHAT: Proves the gate's iff-condition (transfer allowed exactly on the live, exact, right-class bound endpoint) and the no-loss, zero-mutation property of every denial, including the revoked-after-bind case.
// CEP:WHY: Discharges the design.md 9.1 capability-validation obligation and the TM-3 forgery model: a raw word that is not the live bound capability never transfers and never consumes the message.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: four slots (live send, live receive, plus revoked/stale/vacant classes reachable by the symbolic word), queue capacity one starting empty, fully symbolic message triple, one symbolic revoke of the bound send endpoint between the recv and send phases; the state witness is the pending count plus a repeated registry resolution (mutation is excluded by the shared-reference type system); unwind eight.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-ipc --harness proof_capability_gate_enforced; log in verification/evidence/kani/ at integration.
#[kani::proof]
#[kani::unwind(8)]
fn proof_capability_gate_enforced() {
    let mut endpoint_backing = [EndpointSlot::vacant(); PROOF_REGISTRY_SLOTS];
    let mut registry = EndpointRegistry::new(&mut endpoint_backing).unwrap();
    let send_id = registry.create(EndpointClass::Send).unwrap();
    let recv_id = registry.create(EndpointClass::Receive).unwrap();
    let mut message_backing = [Message::new(0, 0, 0); PROOF_GATE_CAPACITY];
    let mut channel = Channel::new(&registry, send_id, recv_id, &mut message_backing).unwrap();
    let raw_recv: u64 = kani::any();
    let token_recv = EndpointId::from_raw(raw_recv);
    let expected_recv = classify(raw_recv, registry.slots);
    let gate_recv =
        matches!(expected_recv, Ok(EndpointClass::Receive)) && raw_recv == recv_id.as_raw();
    match channel.recv(&registry, token_recv) {
        Ok(_received) => {
            assert!(false, "the receive gate delivered on an empty queue");
        }
        Err(IpcError::QueueEmpty) => {
            assert!(gate_recv, "QueueEmpty answered a token that fails the gate");
        }
        Err(denial) => {
            assert!(!gate_recv, "a gate-passing token was denied");
            assert_eq!(
                denial,
                match expected_recv {
                    Err(error) => error,
                    Ok(_) => IpcError::RecvDenied,
                },
                "the receive denial is not the exact typed arm"
            );
            assert_eq!(channel.pending(), NO_PENDING, "a denial mutated the queue");
        }
    }
    let raw_send: u64 = kani::any();
    let token_send = EndpointId::from_raw(raw_send);
    let message = symbolic_message();
    let revoke_live: bool = kani::any();
    if revoke_live {
        registry.revoke(send_id).unwrap();
    }
    // The revoke is the harness's own action, not the send attempt under
    // proof: every word resolving to the revoked slot (live or stale)
    // legitimately reclassifies through it, so the resolution-unchanged
    // witnesses classify against the post-revoke registry.
    let expected_recv_at_send = classify(raw_recv, registry.slots);
    let expected_send = classify(raw_send, registry.slots);
    let gate_send =
        matches!(expected_send, Ok(EndpointClass::Send)) && raw_send == send_id.as_raw();
    match channel.send(&registry, token_send, message) {
        Ok(()) => {
            assert!(gate_send, "a token that fails the gate transferred");
            assert_eq!(
                channel.pending(),
                ONE_PENDING,
                "the transfer did not enqueue"
            );
        }
        Err((IpcError::QueueFull, returned)) => {
            assert!(gate_send, "QueueFull answered a token that fails the gate");
            assert_eq!(returned, message, "a full send consumed the message");
        }
        Err((denial, returned)) => {
            assert!(!gate_send, "a gate-passing token was denied");
            assert_eq!(returned, message, "a denied send consumed the message");
            assert_eq!(
                denial,
                match expected_send {
                    Err(error) => error,
                    Ok(_) => IpcError::SendDenied,
                },
                "the send denial is not the exact typed arm"
            );
            assert_eq!(channel.pending(), NO_PENDING, "a denial mutated the queue");
        }
    }
    assert_eq!(
        registry.lookup(token_send),
        expected_send,
        "the send attempt changed the registry resolution"
    );
    assert_eq!(
        registry.lookup(token_recv),
        expected_recv_at_send,
        "the send attempt changed the receive token's resolution"
    );
}
