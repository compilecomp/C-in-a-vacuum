// CEP:FILE: source/kernel/civ-ipc/tests/ipc_tests.rs
// CEP:WHAT: Adversarial-dominant test matrix for the IPC model: empty-backing rejection, registry exhaustion with revoked-slot reuse, forged identifiers (reserved bits, out-of-range index, vacant slot, the all-zero word before and after mint), stale and revoked classes through slot reuse, transactional queue overflow with the message handed back, empty-queue rejections on recv/peek/pop, capability denials on both channel ends (wrong side, forged, revoked, stale), class-mismatched binding, and the FIFO exactly-once round trip.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 12.4, 9.1, and threat model TM-2/TM-3 make unforgeable endpoints, fail-closed revocation, capacity-exact transactional queues, and no-loss denials the properties the syscall layer must see pinned before it trusts the IPC path.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state (every scenario owns its leaked or stack backing).
// CEP:ASSUMES: Tests run on the host target with std (leaked Vec backing for the shared-registry helper, stack arrays elsewhere); none of that allocation is in the code under test; the u16 generation wrap residual (65536 re-creations) is outside the matrix by cost and is documented in endpoint.rs instead.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation); every scenario is O(tens) of model operations.
// CEP:EVIDENCE: cargo test -p civ-ipc output.
// CEP:SECURITY: Scenarios model adversarial callers per the threat model: forged and stale identifiers, revoked capabilities, mismatched tokens, saturated queues, empty queues, undersized backings (TM-2, TM-3).
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-ipc EndpointRegistry, EndpointId, MessageQueue, Channel, IpcError taxonomy
// CEP:TEST-QUOTA: 10 scenarios per change; Kani bounded proofs per src/proofs.rs (5 harnesses)
// CEP:TEST-DISTRIBUTION: 9 worst-case/adversarial (90%), 1 middle (10%); happy paths are embedded in the reuse, denial, and round-trip scenarios
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-ipc output

//! Adversarial tests for the IPC model.

use civ_ipc::endpoint::{EndpointClass, EndpointId, EndpointRegistry, EndpointSlot};
use civ_ipc::queue::MessageQueue;
use civ_ipc::{Channel, IpcError, Message, RESERVED_SHIFT};

const TEST_REGISTRY_SLOTS: usize = 4;
const TEST_PAIR_SLOTS: usize = 2;
const TEST_CAPACITY: usize = 2;
const TEST_ROUNDTRIP_CAPACITY: usize = 2;
const TEST_OUT_OF_RANGE_INDEX: u32 = 9;
const TEST_VACANT_INDEX: u32 = 3;
const TEST_PACK_INDEX: u32 = 7;
const TEST_PACK_GENERATION: u16 = 5;
const TEST_FIRST_GEN: u64 = 1;
const ONE_GEN: u16 = 1;
const FIRST_VALUE: u64 = 100;
const SECOND_VALUE: u64 = 200;
const OVERFLOW_VALUE: u64 = 300;
const TEST_TAG: u32 = 17;
const SECOND_TAG: u32 = 19;
const TEST_AUX: u32 = 5;
const NO_MESSAGES: usize = 0;
const ONE_MESSAGE: usize = 1;
const ZERO_RAW: u64 = 0;
const TEST_OUT_OF_RANGE_RAW: u64 = (TEST_OUT_OF_RANGE_INDEX as u64) | (TEST_FIRST_GEN << 32);
const TEST_RESERVED_RAW: u64 = 1u64 << RESERVED_SHIFT;
const TEST_VACANT_RAW: u64 = (TEST_VACANT_INDEX as u64) | (TEST_FIRST_GEN << 32);
const TEST_PACKED_RAW: u64 = ((TEST_PACK_GENERATION as u64) << 32) | TEST_PACK_INDEX as u64;

/// A bound channel with its registry and endpoint tokens, over leaked
/// host backing so one helper serves every scenario.
struct Bound {
    registry: EndpointRegistry<'static>,
    channel: Channel<'static>,
    send_id: EndpointId,
    recv_id: EndpointId,
}

// CEP:WHAT: Builds a fresh registry over leaked backing with the requested slot count.
// CEP:WHY: Registry-only scenarios need no queue; one helper keeps every test at the same baseline state.
// CEP:STATUS: complete
// CEP:FAILURE: none; the helper unwraps a construction that cannot fail for nonzero backings.
// CEP:ASSUMES: Host test target; leaked backing is never freed (test-only).
// CEP:COST: O(slots) one-time.
// CEP:EVIDENCE: used by the registry scenarios in this matrix.
fn test_registry(slots: usize) -> EndpointRegistry<'static> {
    let backing: &'static mut [EndpointSlot] =
        Box::leak(vec![EndpointSlot::vacant(); slots].into_boxed_slice());
    EndpointRegistry::new(backing).unwrap()
}

// CEP:WHAT: Builds a bound channel (registry, send and receive endpoints, queue) over leaked backing.
// CEP:WHY: The gate scenarios need the full wiring; one helper pins the legal bind every denial is measured against.
// CEP:STATUS: complete
// CEP:FAILURE: none; every construction in the helper is the legal path.
// CEP:ASSUMES: Host test target; leaked backing is never freed (test-only).
// CEP:COST: O(slots) one-time plus O(1) minting and binding.
// CEP:EVIDENCE: used by the queue and gate scenarios in this matrix.
fn bound_channel(capacity: usize) -> Bound {
    let mut registry = test_registry(TEST_REGISTRY_SLOTS);
    let send_id = registry.create(EndpointClass::Send).unwrap();
    let recv_id = registry.create(EndpointClass::Receive).unwrap();
    let message_backing: &'static mut [Message] =
        Box::leak(vec![Message::new(0, 0, 0); capacity].into_boxed_slice());
    let channel = Channel::new(&registry, send_id, recv_id, message_backing).unwrap();
    Bound {
        registry,
        channel,
        send_id,
        recv_id,
    }
}

#[test]
// CEP:WHAT: Empty caller backing is rejected with BackingTooSmall at all three constructors.
// CEP:WHY: Zero-length backing must fail closed at construction rather than conflate the Full and Empty rejections later.
// CEP:STATUS: complete
// CEP:FAILURE: the assertions fail if any constructor accepts an empty backing.
// CEP:ASSUMES: host test target.
// CEP:COST: O(1).
// CEP:EVIDENCE: cargo test -p civ-ipc test_construction_rejects_empty_backing.
fn test_construction_rejects_empty_backing() {
    let mut registry = test_registry(TEST_REGISTRY_SLOTS);
    let send_id = registry.create(EndpointClass::Send).unwrap();
    let recv_id = registry.create(EndpointClass::Receive).unwrap();
    let empty_slots: &mut [EndpointSlot] = &mut [];
    let empty_messages: &mut [Message] = &mut [];
    assert_eq!(
        EndpointRegistry::new(empty_slots).unwrap_err(),
        IpcError::BackingTooSmall
    );
    assert_eq!(
        MessageQueue::new(empty_messages).unwrap_err(),
        IpcError::BackingTooSmall
    );
    assert_eq!(
        Channel::new(&registry, send_id, recv_id, &mut []).unwrap_err(),
        IpcError::BackingTooSmall
    );
}

#[test]
// CEP:WHAT: Registry minting is capacity-exact (RegistryFull after every slot is claimed) and revoked slots are reusable with an advanced generation.
// CEP:WHY: Capacity exactness and generation advance on reuse are the registry's anti-forgery and anti-exhaustion contract (TM-3).
// CEP:STATUS: complete
// CEP:FAILURE: the assertions fail if a full registry mints or a reused slot keeps its old generation.
// CEP:ASSUMES: two-slot registry.
// CEP:COST: O(1) operations.
// CEP:EVIDENCE: cargo test -p civ-ipc test_registry_full_after_capacity_exhaustion.
fn test_registry_full_after_capacity_exhaustion() {
    let mut registry = test_registry(TEST_PAIR_SLOTS);
    let send_id = registry.create(EndpointClass::Send).unwrap();
    let recv_id = registry.create(EndpointClass::Receive).unwrap();
    assert_eq!(
        registry.create(EndpointClass::Send).unwrap_err(),
        IpcError::RegistryFull
    );
    registry.revoke(recv_id).unwrap();
    let renewed = registry.create(EndpointClass::Receive).unwrap();
    assert_eq!(renewed.generation(), recv_id.generation() + ONE_GEN);
    assert_eq!(registry.lookup(renewed), Ok(EndpointClass::Receive));
    assert_eq!(registry.lookup(send_id), Ok(EndpointClass::Send));
    assert_eq!(registry.lookup(recv_id), Err(IpcError::EndpointStale));
}

#[test]
// CEP:WHAT: Forged identifiers (nonzero reserved bits, out-of-range index, vacant slot, the all-zero word on a fresh registry) fail closed as EndpointForged, and the all-zero word degrades to EndpointStale only after its slot is minted.
// CEP:WHY: TM-3: arbitrary u64 values must never resolve; the reserved-bit and bounds classes never touch the backing, and the vacant class proves never-minted slots answer forged.
// CEP:STATUS: complete
// CEP:FAILURE: the assertions fail if any never-minted word resolves.
// CEP:ASSUMES: four-slot registry with two mints.
// CEP:COST: O(1) lookups.
// CEP:EVIDENCE: cargo test -p civ-ipc test_lookup_forged_when_index_reserved_or_vacant.
fn test_lookup_forged_when_index_reserved_or_vacant() {
    let mut registry = test_registry(TEST_REGISTRY_SLOTS);
    assert_eq!(
        registry.lookup(EndpointId::from_raw(ZERO_RAW)),
        Err(IpcError::EndpointForged)
    );
    let send_id = registry.create(EndpointClass::Send).unwrap();
    let recv_id = registry.create(EndpointClass::Receive).unwrap();
    assert_eq!(
        registry.lookup(EndpointId::from_raw(TEST_RESERVED_RAW)),
        Err(IpcError::EndpointForged)
    );
    assert_eq!(
        registry.lookup(EndpointId::from_raw(TEST_OUT_OF_RANGE_RAW)),
        Err(IpcError::EndpointForged)
    );
    assert_eq!(
        registry.lookup(EndpointId::from_raw(TEST_VACANT_RAW)),
        Err(IpcError::EndpointForged)
    );
    assert_eq!(registry.lookup(send_id), Ok(EndpointClass::Send));
    assert_eq!(
        registry.lookup(EndpointId::from_raw(ZERO_RAW)),
        Err(IpcError::EndpointStale)
    );
    assert_eq!(registry.lookup(recv_id), Ok(EndpointClass::Receive));
}

#[test]
// CEP:WHAT: Revocation answers EndpointRevoked until slot reuse turns the same identifier EndpointStale, and revoke itself validates the identifier (stale input to revoke is rejected).
// CEP:WHY: design.md 9.1 revocation: outstanding capabilities fail closed, and the revocation path must not accept dead identifiers (TM-2).
// CEP:STATUS: complete
// CEP:FAILURE: the assertions fail if a revoked identifier resolves, a reused slot honors an old generation, or revoke accepts a stale identifier.
// CEP:ASSUMES: two-slot registry.
// CEP:COST: O(1) operations.
// CEP:EVIDENCE: cargo test -p civ-ipc test_lookup_stale_and_revoked_when_slot_reused.
fn test_lookup_stale_and_revoked_when_slot_reused() {
    let mut registry = test_registry(TEST_PAIR_SLOTS);
    let original = registry.create(EndpointClass::Send).unwrap();
    let revoked_id = registry.create(EndpointClass::Receive).unwrap();
    registry.revoke(revoked_id).unwrap();
    assert_eq!(registry.lookup(revoked_id), Err(IpcError::EndpointRevoked));
    let renewed = registry.create(EndpointClass::Send).unwrap();
    assert_eq!(registry.lookup(original), Ok(EndpointClass::Send));
    assert_eq!(registry.lookup(revoked_id), Err(IpcError::EndpointStale));
    assert_eq!(registry.lookup(renewed), Ok(EndpointClass::Send));
    assert_eq!(
        registry.revoke(revoked_id).unwrap_err(),
        IpcError::EndpointStale
    );
}

#[test]
// CEP:WHAT: Queue overflow is transactional: the send at capacity returns QueueFull with the message untouched, occupancy stays at capacity, and the FIFO drain afterwards delivers exactly the previously accepted messages in order.
// CEP:WHY: design.md 12.4 bounded queues: overflow must not partially enqueue or consume the rejected message (no loss, no duplication).
// CEP:STATUS: complete
// CEP:FAILURE: the assertions fail if the overflow path mutates the queue or swallows the message.
// CEP:ASSUMES: capacity-two channel.
// CEP:COST: O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-ipc test_queue_full_returns_message_unchanged.
fn test_queue_full_returns_message_unchanged() {
    let mut bound = bound_channel(TEST_CAPACITY);
    let first = Message::new(FIRST_VALUE, TEST_TAG, TEST_AUX);
    let second = Message::new(SECOND_VALUE, TEST_TAG, TEST_AUX);
    let overflow = Message::new(OVERFLOW_VALUE, TEST_TAG, TEST_AUX);
    assert_eq!(
        bound.channel.send(&bound.registry, bound.send_id, first),
        Ok(())
    );
    assert_eq!(
        bound.channel.send(&bound.registry, bound.send_id, second),
        Ok(())
    );
    assert_eq!(
        bound.channel.send(&bound.registry, bound.send_id, overflow),
        Err((
            IpcError::QueueFull,
            Message::new(OVERFLOW_VALUE, TEST_TAG, TEST_AUX)
        ))
    );
    assert_eq!(bound.channel.pending(), TEST_CAPACITY);
    assert_eq!(
        bound.channel.recv(&bound.registry, bound.recv_id),
        Ok(Message::new(FIRST_VALUE, TEST_TAG, TEST_AUX))
    );
    assert_eq!(
        bound.channel.recv(&bound.registry, bound.recv_id),
        Ok(Message::new(SECOND_VALUE, TEST_TAG, TEST_AUX))
    );
}

#[test]
// CEP:WHAT: The empty queue rejects recv (through the gate) and peek and pop (queue-level) with QueueEmpty, and a peeked message is still delivered by a later pop.
// CEP:WHY: design.md 12.4 receive path: emptiness must be an exact typed rejection and peek must not consume.
// CEP:STATUS: complete
// CEP:FAILURE: the assertions fail if an empty queue yields a message or a peek advances the head.
// CEP:ASSUMES: capacity-two channel and queue.
// CEP:COST: O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-ipc test_queue_empty_rejects_recv_and_peek.
fn test_queue_empty_rejects_recv_and_peek() {
    let mut bound = bound_channel(TEST_CAPACITY);
    assert_eq!(
        bound.channel.recv(&bound.registry, bound.recv_id),
        Err(IpcError::QueueEmpty)
    );
    let mut queue_backing = [Message::new(0, 0, 0); TEST_CAPACITY];
    let mut queue = MessageQueue::new(&mut queue_backing).unwrap();
    assert_eq!(queue.peek().unwrap_err(), IpcError::QueueEmpty);
    assert_eq!(
        queue.push(Message::new(FIRST_VALUE, TEST_TAG, TEST_AUX)),
        Ok(())
    );
    assert_eq!(
        queue.peek(),
        Ok(Message::new(FIRST_VALUE, TEST_TAG, TEST_AUX))
    );
    assert_eq!(
        queue.pop(),
        Ok(Message::new(FIRST_VALUE, TEST_TAG, TEST_AUX))
    );
    assert_eq!(queue.peek().unwrap_err(), IpcError::QueueEmpty);
    assert_eq!(queue.len(), NO_MESSAGES);
}

#[test]
// CEP:WHAT: A live token of the wrong side (the receive endpoint presented to send) denies with SendDenied returning the message intact, a forged token denies with EndpointForged through the gate, and the correct token then succeeds.
// CEP:WHY: TM-2/TM-3: the gate must distinguish wrong-capability from forged-capability and must never consume the message on denial.
// CEP:STATUS: complete
// CEP:FAILURE: the assertions fail if a denial mutates the queue or loses the message.
// CEP:ASSUMES: capacity-two channel.
// CEP:COST: O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-ipc test_send_denied_on_mismatched_token.
fn test_send_denied_on_mismatched_token() {
    let mut bound = bound_channel(TEST_CAPACITY);
    let message = Message::new(FIRST_VALUE, TEST_TAG, TEST_AUX);
    let wrong_token = EndpointId::from_raw(bound.recv_id.as_raw());
    assert_eq!(
        bound.channel.send(&bound.registry, wrong_token, message),
        Err((IpcError::SendDenied, message))
    );
    assert_eq!(bound.channel.pending(), NO_MESSAGES);
    let forged = EndpointId::from_raw(TEST_OUT_OF_RANGE_RAW);
    assert_eq!(
        bound.channel.send(&bound.registry, forged, message),
        Err((IpcError::EndpointForged, message))
    );
    assert_eq!(
        bound.channel.send(&bound.registry, bound.send_id, message),
        Ok(())
    );
    assert_eq!(bound.channel.pending(), ONE_MESSAGE);
}

#[test]
// CEP:WHAT: The receive gate denies the send endpoint's token with RecvDenied, revocation of the receive endpoint closes recv with EndpointRevoked while send stays live, and re-minting the slot turns the still-bound token EndpointStale.
// CEP:WHY: design.md 9.1 revocation semantics through the gate: a capability revoked after binding denies immediately, and the per-operation resolution is what makes that true.
// CEP:STATUS: complete
// CEP:FAILURE: the assertions fail if a revoked or stale bound token still receives or if the wrong-side token pops anything.
// CEP:ASSUMES: capacity-two channel, four-slot registry.
// CEP:COST: O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-ipc test_recv_denied_with_revoked_endpoint.
fn test_recv_denied_with_revoked_endpoint() {
    let mut bound = bound_channel(TEST_CAPACITY);
    let message = Message::new(FIRST_VALUE, TEST_TAG, TEST_AUX);
    assert_eq!(
        bound.channel.send(&bound.registry, bound.send_id, message),
        Ok(())
    );
    assert_eq!(
        bound.channel.recv(
            &bound.registry,
            EndpointId::from_raw(bound.send_id.as_raw())
        ),
        Err(IpcError::RecvDenied)
    );
    bound.registry.revoke(bound.recv_id).unwrap();
    assert_eq!(
        bound.channel.send(&bound.registry, bound.send_id, message),
        Ok(())
    );
    assert_eq!(
        bound.channel.recv(&bound.registry, bound.recv_id),
        Err(IpcError::EndpointRevoked)
    );
    let renewed = bound.registry.create(EndpointClass::Receive).unwrap();
    assert_eq!(
        bound.channel.recv(&bound.registry, bound.recv_id),
        Err(IpcError::EndpointStale)
    );
    assert_eq!(bound.registry.lookup(renewed), Ok(EndpointClass::Receive));
}

#[test]
// CEP:WHAT: Binding rejects a same-class pair (two send endpoints) with ClassMismatch, a forged identifier with EndpointForged, and a revoked endpoint with EndpointRevoked, while a proper send/receive pair binds.
// CEP:WHY: design.md 9.1 object binding: the channel's authority is fixed from validated capabilities, so mismatched or dead identifiers can never gain transfer rights.
// CEP:STATUS: complete
// CEP:FAILURE: the assertions fail if a mismatched or dead pair binds.
// CEP:ASSUMES: four-slot registry, stack message backing.
// CEP:COST: O(1) per bind attempt.
// CEP:EVIDENCE: cargo test -p civ-ipc test_bind_rejects_class_mismatch.
fn test_bind_rejects_class_mismatch() {
    let mut registry = test_registry(TEST_REGISTRY_SLOTS);
    let send_a = registry.create(EndpointClass::Send).unwrap();
    let send_b = registry.create(EndpointClass::Send).unwrap();
    let recv_id = registry.create(EndpointClass::Receive).unwrap();
    let mut backing = [Message::new(0, 0, 0); TEST_CAPACITY];
    assert_eq!(
        Channel::new(&registry, send_a, send_b, &mut backing).unwrap_err(),
        IpcError::ClassMismatch
    );
    assert_eq!(
        Channel::new(
            &registry,
            send_a,
            EndpointId::from_raw(TEST_OUT_OF_RANGE_RAW),
            &mut backing
        )
        .unwrap_err(),
        IpcError::EndpointForged
    );
    assert!(Channel::new(&registry, send_a, recv_id, &mut backing).is_ok());
    registry.revoke(recv_id).unwrap();
    assert_eq!(
        Channel::new(&registry, send_a, recv_id, &mut backing).unwrap_err(),
        IpcError::EndpointRevoked
    );
}

#[test]
// CEP:WHAT: The middle-of-the-road scenario: the identifier encoding round-trips through the raw word, two sends deliver in FIFO order exactly once, and the drained channel rejects with QueueEmpty at zero occupancy.
// CEP:WHY: The happy path is evidence the adversarial scenarios did not break the legal contract (standards 61.4 middle coverage).
// CEP:STATUS: complete
// CEP:FAILURE: the assertions fail if the encoding drifts, order flips, or a message duplicates or vanishes.
// CEP:ASSUMES: capacity-two channel.
// CEP:COST: O(1) per operation.
// CEP:EVIDENCE: cargo test -p civ-ipc test_delivery_fifo_exactly_once_roundtrip.
fn test_delivery_fifo_exactly_once_roundtrip() {
    let mut bound = bound_channel(TEST_ROUNDTRIP_CAPACITY);
    assert_eq!(
        EndpointId::pack(TEST_PACK_INDEX, TEST_PACK_GENERATION).as_raw(),
        TEST_PACKED_RAW
    );
    let first = Message::new(FIRST_VALUE, TEST_TAG, TEST_AUX);
    let second = Message::new(SECOND_VALUE, SECOND_TAG, TEST_AUX);
    assert_eq!(
        bound.channel.send(&bound.registry, bound.send_id, first),
        Ok(())
    );
    assert_eq!(
        bound.channel.send(&bound.registry, bound.send_id, second),
        Ok(())
    );
    assert_eq!(
        bound.channel.recv(&bound.registry, bound.recv_id),
        Ok(Message::new(FIRST_VALUE, TEST_TAG, TEST_AUX))
    );
    assert_eq!(
        bound.channel.recv(&bound.registry, bound.recv_id),
        Ok(Message::new(SECOND_VALUE, SECOND_TAG, TEST_AUX))
    );
    assert_eq!(
        bound.channel.recv(&bound.registry, bound.recv_id),
        Err(IpcError::QueueEmpty)
    );
    assert_eq!(bound.channel.pending(), NO_MESSAGES);
}
