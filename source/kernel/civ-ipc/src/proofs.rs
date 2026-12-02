// CEP:FILE: source/kernel/civ-ipc/src/proofs.rs
// CEP:WHAT: The queue-semantics Kani harnesses for the IPC model plus the shared proof-side symbolic-message builder: FIFO conservation over interleaved symbolic send/recv sequences, capacity exactness with transactional overflow, and transfer-once message conservation (the endpoint-identifier and gate harnesses live in proofs_endpoint.rs).
// CEP:WHY: design.md 12.4 and threat model TM-2 make exact FIFO delivery, capacity-exact bounded queues, and exactly-once transfer mechanical obligations (standards 54.1 FV prime law), discharged against the shipped source with bounded symbolic adversaries, not review comments.
// CEP:CLASS: FV-1
// CEP:STATUS: complete
// CEP:FAILURE: A failing harness aborts cargo kani with a counterexample trace; a harness that fails to compile blocks the Kani run. Harnesses are excluded from non-Kani builds by cfg(kani).
// CEP:ASSUMES: Bounded model: two-sided channels over two-slot registries, queues of capacity two to four, fully symbolic message triples, interleaved action sequences of at most six steps (declared per harness), and per-harness unwind bounds; the token discipline (live bound endpoints) is the gate harness's declared scope in proofs_endpoint.rs.
// CEP:COST: proof-time only; cfg(kani) links zero instructions into any kernel or test image.
// CEP:EVIDENCE: cargo kani -p civ-ipc --harness <name>; per-harness logs in verification/evidence/kani/ at integration; status per the proof registry.
// CEP:SECURITY: Harnesses model the adversarial caller (TM-2: arbitrary payloads and action interleavings) with kani::any over the full message field space.
// CEP:FV-CLASS: FV-1
// CEP:FV-PROVER: Kani 0.68.0 / CBMC 6.11.0 (recorded in verification/evidence/toolchain.json at proof time)
// CEP:FV-SCRIPT: cargo kani -p civ-ipc --harness proof_<name>
// CEP:FV-SORRY-COUNT: 0
// CEP:FV-REFINEMENT: Harnesses exercise the exact shipped source (no abstract model). Bounded: action sequences of at most six steps and queue capacities of at most four. Unbounded universality is not claimed and is the declared FV-1 gap, mitigated by the adversarial unit matrix in tests/ipc_tests.rs.
// CEP:FV-AXIOMS: none
//! Kani proof harnesses for the IPC queue semantics.
//!
//! FIFO conservation, capacity exactness, and transfer-once live
//! here; every harness runs against the shipped source with bounds
//! declared per harness and registered in the proof registry.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::endpoint::{EndpointClass, EndpointRegistry, EndpointSlot};
use crate::error::IpcError;
use crate::gate::Channel;
use crate::message::Message;

/// Endpoint count for the two-sided channel harnesses.
const PROOF_ENDPOINTS: usize = 2;
/// Interleaved action count for the FIFO harness.
const PROOF_FIFO_STEPS: usize = 6;
/// Queue capacity for the FIFO harness.
const PROOF_FIFO_CAPACITY: usize = 4;
/// Queue capacity for the capacity-exactness harness.
const PROOF_CAPACITY_SLOTS: usize = 3;
/// Interleaved action count for the transfer-once harness.
const PROOF_TRANSFER_STEPS: usize = 4;
/// Queue capacity for the transfer-once harness.
const PROOF_TRANSFER_CAPACITY: usize = 2;
/// Symbolic send-count bound for the capacity harness (capacity plus one).
const PROOF_SENDS_MAX: u32 = PROOF_CAPACITY_SLOTS as u32 + 1;

/// Builds a fully symbolic message triple.
// CEP:WHAT: Builds a message from three symbolic fields.
// CEP:WHY: Payload conservation and FIFO properties must hold for every triple, so the adversary gets the full field space (TM-2: payloads are untrusted).
// CEP:STATUS: complete
// CEP:FAILURE: none; total over the full field domains.
// CEP:ASSUMES: The three fields are unconstrained symbolic values.
// CEP:COST: proof-time only; three symbolic words.
// CEP:EVIDENCE: used by the payload-bearing harnesses in this file and in proofs_endpoint.rs.
pub(crate) fn symbolic_message() -> Message {
    let value: u64 = kani::any();
    let tag: u32 = kani::any();
    let aux: u32 = kani::any();
    Message::new(value, tag, aux)
}

/// Harness: FIFO conservation. Over interleaved symbolic send/recv
/// sequences on a bound-token channel, every successful receive
/// returns exactly the model FIFO's head (messages deliver in send
/// order), `QueueFull` occurs exactly at capacity with the message
/// returned intact and occupancy unchanged, `QueueEmpty` occurs
/// exactly when the model is drained, occupancy equals
/// sent-minus-delivered at every step and never exceeds capacity,
/// and the final drain delivers the exact remaining sequence.
// CEP:ID: CS-e36
// CEP:WHAT: Proves FIFO order conservation and the exactness of the full/empty rejections over interleaved symbolic send/recv sequences.
// CEP:WHY: Discharges the design.md 12.4 message-queue contract (bounded FIFO delivery with typed, transactional capacity rejections) over bounded adversarial schedules.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: six interleaved actions (symbolic send/recv choice each step, fully symbolic message triples), queue capacity four, two endpoints, live bound tokens (the gate's denial space is proof_capability_gate_enforced's scope); unwind twelve.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-ipc --harness proof_send_recv_fifo_conservation; log in verification/evidence/kani/ at integration.
#[kani::proof]
#[kani::unwind(12)]
fn proof_send_recv_fifo_conservation() {
    let mut endpoint_backing = [EndpointSlot::vacant(); PROOF_ENDPOINTS];
    let mut registry = EndpointRegistry::new(&mut endpoint_backing).unwrap();
    let send_id = registry.create(EndpointClass::Send).unwrap();
    let recv_id = registry.create(EndpointClass::Receive).unwrap();
    let mut message_backing = [Message::new(0, 0, 0); PROOF_FIFO_CAPACITY];
    let mut channel = Channel::new(&registry, send_id, recv_id, &mut message_backing).unwrap();
    let mut model = [Message::new(0, 0, 0); PROOF_FIFO_STEPS];
    let mut sent: usize = 0;
    let mut delivered: usize = 0;
    for _ in 0..PROOF_FIFO_STEPS {
        let send_action: bool = kani::any();
        let message = symbolic_message();
        if send_action {
            match channel.send(&registry, send_id, message) {
                Ok(()) => {
                    model[sent] = message;
                    sent += 1;
                }
                Err((IpcError::QueueFull, returned)) => {
                    assert_eq!(returned, message, "a full queue consumed the message");
                    assert_eq!(
                        channel.pending(),
                        PROOF_FIFO_CAPACITY,
                        "QueueFull rejected below capacity"
                    );
                }
                Err((denial, returned)) => {
                    assert_eq!(returned, message, "a denied send consumed the message");
                    assert!(
                        false,
                        "live bound send token denied with {denial:?} on an under-capacity queue"
                    );
                }
            }
        } else {
            match channel.recv(&registry, recv_id) {
                Ok(received) => {
                    assert!(
                        delivered < sent,
                        "a receive delivered without a matching send"
                    );
                    assert_eq!(
                        received, model[delivered],
                        "FIFO order violated at the model head"
                    );
                    delivered += 1;
                }
                Err(IpcError::QueueEmpty) => {
                    assert_eq!(
                        delivered, sent,
                        "QueueEmpty rejected while the model held messages"
                    );
                }
                Err(denial) => {
                    assert!(false, "live bound recv token denied with {denial:?}");
                }
            }
        }
        assert_eq!(
            channel.pending(),
            sent - delivered,
            "occupancy diverged from the model accounting"
        );
        assert!(
            channel.pending() <= PROOF_FIFO_CAPACITY,
            "occupancy exceeded capacity"
        );
    }
    while delivered < sent {
        let received = channel.recv(&registry, recv_id).unwrap();
        assert_eq!(received, model[delivered], "drain violated FIFO order");
        delivered += 1;
    }
    assert_eq!(channel.pending(), 0, "drain left messages behind");
    assert_eq!(
        channel.recv(&registry, recv_id),
        Err(IpcError::QueueEmpty),
        "the drained queue did not reject exactly"
    );
}

/// Harness: capacity exactness. For a symbolic send count in
/// zero..=capacity+1, every send below capacity succeeds, the send
/// exactly at capacity rejects with `QueueFull` returning the exact
/// message (transactional: occupancy stays at capacity and the
/// accepted prefix is unchanged), occupancy never exceeds capacity
/// and equals the accepted count, the drain delivers exactly the
/// accepted messages in order, and the drained queue rejects the
/// next receive with `QueueEmpty`.
// CEP:ID: CS-e38
// CEP:WHAT: Proves the queue holds exactly its capacity at most, rejects Full exactly at capacity with a transactional no-partial-enqueue overflow, and rejects Empty exactly at zero.
// CEP:WHY: Discharges the design.md 12.4 bounded-queue obligation: overflow and underflow are exact typed rejections and never lose, duplicate, or partially accept a message.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: capacity three, symbolic send count in zero..=four (capacity plus one), value-distinct messages numbered by send index, live bound tokens; unwind eight.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-ipc --harness proof_capacity_exactness; log in verification/evidence/kani/ at integration.
#[kani::proof]
#[kani::unwind(8)]
fn proof_capacity_exactness() {
    let mut endpoint_backing = [EndpointSlot::vacant(); PROOF_ENDPOINTS];
    let mut registry = EndpointRegistry::new(&mut endpoint_backing).unwrap();
    let send_id = registry.create(EndpointClass::Send).unwrap();
    let recv_id = registry.create(EndpointClass::Receive).unwrap();
    let mut message_backing = [Message::new(0, 0, 0); PROOF_CAPACITY_SLOTS];
    let mut channel = Channel::new(&registry, send_id, recv_id, &mut message_backing).unwrap();
    let sends: u32 = kani::any();
    kani::assume(sends <= PROOF_SENDS_MAX);
    let mut accepted: usize = 0;
    for index in 0..sends {
        let message = Message::new(u64::from(index), 0, 0);
        match channel.send(&registry, send_id, message) {
            Ok(()) => {
                accepted += 1;
            }
            Err((IpcError::QueueFull, returned)) => {
                assert_eq!(returned, message, "the overflow path consumed the message");
                assert_eq!(
                    accepted, PROOF_CAPACITY_SLOTS,
                    "QueueFull rejected before capacity"
                );
                assert_eq!(
                    channel.pending(),
                    PROOF_CAPACITY_SLOTS,
                    "the overflow path changed occupancy"
                );
            }
            Err((denial, returned)) => {
                assert_eq!(returned, message, "a denied send consumed the message");
                assert!(false, "live bound token denied with {denial:?}");
            }
        }
        assert!(
            channel.pending() <= PROOF_CAPACITY_SLOTS,
            "occupancy exceeded capacity"
        );
    }
    assert_eq!(
        accepted,
        (sends as usize).min(PROOF_CAPACITY_SLOTS),
        "the accepted count is not the truncated send count"
    );
    assert_eq!(
        channel.pending(),
        accepted,
        "occupancy diverged from the accepted count"
    );
    for index in 0..accepted {
        let received = channel.recv(&registry, recv_id).unwrap();
        assert_eq!(
            received,
            Message::new(index as u64, 0, 0),
            "the drain delivered a message out of order or a partial enqueue"
        );
    }
    assert_eq!(channel.pending(), 0, "the drain left messages behind");
    assert_eq!(
        channel.recv(&registry, recv_id),
        Err(IpcError::QueueEmpty),
        "the drained queue did not reject exactly"
    );
}

/// Harness: transfer-once message conservation. Over interleaved
/// symbolic send/receive actions on a channel holding the only copy
/// of a symbolic payload, the conservation law
/// source-plus-queued-plus-delivered equals one at every step: the
/// source keeps the message on every rejected send (it is returned,
/// not consumed), a successful send moves it into the queue exactly
/// once, a successful receive moves it to the delivered side exactly
/// once, the drain delivers exactly the accepted count, and the
/// payload is never duplicated or lost within the bound.
// CEP:ID: CS-e40
// CEP:WHAT: Proves a message payload appears in exactly one place across the source, the queue, and the delivered set over bounded adversarial action sequences.
// CEP:WHY: Discharges the design.md 12.4 transfer-once ownership obligation: exactly-once delivery with no duplication and no loss on any interleaving, including rejected sends that hand the message back.
// CEP:STATUS: complete
// CEP:FAILURE: A violated property aborts cargo kani with a counterexample; a broken harness precondition panics the harness.
// CEP:ASSUMES: Declared model bound: four interleaved actions, queue capacity two (at most one in-flight message by construction, so the Full arm is out of this harness's space and is covered by proof_capacity_exactness), live bound tokens, a single symbolic payload; unwind eight.
// CEP:COST: proof-time only; cfg(kani) excludes harnesses from all non-Kani builds.
// CEP:EVIDENCE: cargo kani -p civ-ipc --harness proof_message_transfer_once; log in verification/evidence/kani/ at integration.
#[kani::proof]
#[kani::unwind(8)]
fn proof_message_transfer_once() {
    let mut endpoint_backing = [EndpointSlot::vacant(); PROOF_ENDPOINTS];
    let mut registry = EndpointRegistry::new(&mut endpoint_backing).unwrap();
    let send_id = registry.create(EndpointClass::Send).unwrap();
    let recv_id = registry.create(EndpointClass::Receive).unwrap();
    let mut message_backing = [Message::new(0, 0, 0); PROOF_TRANSFER_CAPACITY];
    let mut channel = Channel::new(&registry, send_id, recv_id, &mut message_backing).unwrap();
    let payload = symbolic_message();
    let mut source = Some(payload);
    let mut sent_count: usize = 0;
    let mut delivered: usize = 0;
    for _ in 0..PROOF_TRANSFER_STEPS {
        let send_action: bool = kani::any();
        if send_action {
            if let Some(message) = source.take() {
                match channel.send(&registry, send_id, message) {
                    Ok(()) => {
                        sent_count += 1;
                    }
                    Err((_, returned)) => {
                        source = Some(returned);
                    }
                }
            }
        } else {
            match channel.recv(&registry, recv_id) {
                Ok(received) => {
                    assert_eq!(received, payload, "a foreign payload entered the system");
                    delivered += 1;
                }
                Err(IpcError::QueueEmpty) => {
                    assert_eq!(channel.pending(), 0, "empty rejection with messages queued");
                }
                Err(denial) => {
                    assert!(false, "live bound recv token denied with {denial:?}");
                }
            }
        }
        assert!(
            sent_count <= 1,
            "a consumed source sent twice (duplication)"
        );
        assert_eq!(
            source.is_some() as usize + channel.pending() + delivered,
            1,
            "the message count across source, queue, and delivered diverged"
        );
    }
    for _ in 0..PROOF_TRANSFER_CAPACITY {
        match channel.recv(&registry, recv_id) {
            Ok(received) => {
                assert_eq!(received, payload, "the drain delivered a foreign payload");
                delivered += 1;
            }
            Err(IpcError::QueueEmpty) => {
                break;
            }
            Err(denial) => {
                assert!(false, "live bound recv token denied with {denial:?}");
            }
        }
    }
    assert_eq!(
        delivered, sent_count,
        "delivery count diverged from the accepted count (loss or duplication)"
    );
    assert_eq!(
        source.is_some() as usize + delivered,
        1,
        "the drained system no longer holds exactly one message"
    );
}
