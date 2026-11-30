// CEP:FILE: source/kernel/civ-proc/src/table.rs
// CEP:WHAT: The process table state machine over a caller-provided backing store: generational process identifiers, an intrusive free list, the five-state lifecycle transitions, exit status, credentials, and per-process handle-salt isolation for capability transfer.
// CEP:WHY: design.md 3.2 requires a process object, process identifier allocator, creation, destruction, termination, suspension, resumption, credentials, exit status, and a process capability table; design.md 9.1 capability transfer and threat model TM-3 require that a handle leaked from one process fails closed in another, which the per-process salt provides within the declared model (ticket CIV-3 scope).
// CEP:CLASS: CEP-1
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CIV-3
// CEP:FAILURE: Every operation returns a typed error (ProcError) instead of panicking; failed operations leave state unchanged; no allocation; no I/O.
// CEP:ASSUMES: Generation counters are u32 and advance only on destroy; a process slot destroyed 2^32 times wraps its generation (residual recorded in threat model TM-3); the table is single-owner, not Sync/Send beyond the backing store's autotraits; handle salts are kernel-supplied entropy (the hardware RNG interface, design.md 1.1.26, is UNDEFINED at this increment, so salts arrive as caller arguments and the bounded model treats them as symbolic).
// CEP:COST: create, destroy, and every lifecycle transition O(1) via the intrusive free list; export/import O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in source/kernel/civ-proc/tests/process_tests.rs; Kani proofs proof_process_state_machine_total, proof_salt_isolates_handles; entries in verification/proof-registry.json.
// CEP:SECURITY: This is the process boundary of the authority model (design.md 3.2, 9.1; threat model TM-3): process identifiers are untrusted u64 values, every lifecycle transition is predicate-checked, and a handle exported under one process's salt resolves to a different capability value under any other process's salt within the declared model.

//! Process table state machine.

use crate::error::ProcError;
use crate::state::ProcessState;
use civ_capability::Handle;

/// One process slot: lifecycle state, credentials, exit status, generation,
/// handle salt, free-list link, and occupancy.
// CEP:WHAT: One process slot holding the lifecycle state, credentials, exit status, generation, handle salt, and free-list link.
// CEP:WHY: A plain-data slot keeps the storage inspectable and Copy-safe while fields stay private so lifecycle, generation, and salt can only change through the checked table operations.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: Generation, salt, and free-list semantics are enforced exclusively by ProcessTable; enforced by private fields.
// CEP:COST: O(1) per field access; Copy type with no drop glue.
// CEP:EVIDENCE: cargo test -p civ-proc table suite.
// CEP:SECURITY: Slot contents are the stored authority boundary; private fields prevent forgery of state, generation, or salt outside the table.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProcEntry {
    // Crate-visible for the CEP-SMT-01 transactionality state witness.
    pub(crate) state: ProcessState,
    pub(crate) credentials: u64,
    pub(crate) exit_status: u64,
    pub(crate) generation: u32,
    pub(crate) handle_salt: Option<u64>,
    pub(crate) next_free: Option<u32>,
    pub(crate) allocated: bool,
}

impl ProcEntry {
    /// The uninitialized slot value.
    // CEP:WHAT: Constructs the empty, unallocated process slot value.
    // CEP:WHY: Caller-provided backing memory must never surface as a live process; a single named empty value makes the initialization contract mechanical.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: Generation semantics (advance on destroy, reset at construction) are enforced exclusively by ProcessTable.
    // CEP:COST: O(1); constant fold.
    // CEP:EVIDENCE: cargo test -p civ-proc test_table_initializes_backing.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            state: ProcessState::Terminated,
            credentials: 0,
            exit_status: 0,
            generation: 0,
            handle_salt: None,
            next_free: None,
            allocated: false,
        }
    }
}

/// An opaque process identifier: slot index in the low 32 bits, generation in
/// the high 32 bits.
// CEP:WHAT: The opaque process identifier packing a slot index and generation into one u64.
// CEP:WHY: A register-sized opaque token with a generation stamp makes process identifier reuse fail closed exactly like capability handles (threat model TM-3); resolution validates every component.
// CEP:STATUS: complete
// CEP:FAILURE: none; plain data type with no failure paths of its own.
// CEP:ASSUMES: The encoding is validated only at resolution time; the type accepts any packed value by design.
// CEP:COST: O(1) pack/unpack; Copy type with no drop glue.
// CEP:EVIDENCE: cargo test -p civ-proc test_pid_roundtrip_encoding; Kani proof proof_salt_isolates_handles.
// CEP:SECURITY: The token names a process; it leaks no table internals beyond what a successful resolution returns.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Pid(u64);

impl Pid {
    /// Packs a slot index and generation into a process identifier.
    // CEP:WHAT: Packs a slot index and generation into the opaque identifier encoding.
    // CEP:WHY: One u64 identifier keeps the token register-sized; packing is the only place the encoding is defined.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: any index/generation pair is encodable; resolution validates.
    // CEP:COST: O(1); one shift and one OR.
    // CEP:EVIDENCE: cargo test -p civ-proc test_pid_roundtrip_encoding.
    #[inline]
    pub const fn pack(slot_index: u32, generation: u32) -> Self {
        Self(((generation as u64) << 32) | slot_index as u64)
    }

    /// Rebuilds an identifier from a raw value; every u64 is a legal
    /// encoding.
    // CEP:WHAT: Rebuilds a process identifier from a raw u64 value.
    // CEP:WHY: Kernel boundaries (syscalls, IPC) deliver identifiers as raw values; one explicit unpacking constructor keeps the encoding defined in one place while resolution validates every component.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function by design.
    // CEP:ASSUMES: The raw value is untrusted; resolution validates.
    // CEP:COST: O(1); single register move.
    // CEP:EVIDENCE: cargo test -p civ-proc test_pid_roundtrip_encoding.
    #[inline]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw identifier value.
    // CEP:WHAT: Returns the raw u64 identifier value.
    // CEP:WHY: Identifiers cross kernel boundaries as raw values; explicit conversion marks the boundary.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-proc test_pid_roundtrip_encoding.
    #[inline]
    pub const fn as_raw(self) -> u64 {
        self.0
    }

    /// Slot index component of the identifier.
    // CEP:WHAT: Extracts the slot index from the identifier encoding.
    // CEP:WHY: Resolution's bounds check needs the index; extraction here keeps the encoding defined in one place.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one mask.
    // CEP:EVIDENCE: cargo test -p civ-proc test_pid_roundtrip_encoding.
    #[inline]
    pub const fn slot_index(self) -> u32 {
        self.0 as u32
    }

    /// Generation component of the identifier.
    // CEP:WHAT: Extracts the generation from the identifier encoding.
    // CEP:WHY: Resolution's staleness check compares this against the slot's live generation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1); one shift.
    // CEP:EVIDENCE: cargo test -p civ-proc test_pid_roundtrip_encoding.
    #[inline]
    pub const fn generation(self) -> u32 {
        (self.0 >> 32) as u32
    }
}

/// The process table over a caller-provided backing store.
// CEP:WHAT: The process table state machine: identifier allocation, lifecycle transitions, exit status, credentials, and per-process handle-salt isolation.
// CEP:WHY: Centralizing the lifecycle in one checked state machine makes the process boundary single-gated and provable (design.md 3.2); the salt table makes cross-process handle leakage fail closed within the declared model (threat model TM-3, ticket CIV-3 scope).
// CEP:STATUS: partial
// CEP:OWNER: civ-maintainer
// CEP:TICKET: CIV-3
// CEP:FAILURE: Every operation returns a typed error instead of panicking; failed operations leave state unchanged.
// CEP:ASSUMES: Single-owner access; capacity within u32::MAX slots (validated at construction); salt entropy is caller-supplied kernel entropy (design.md 1.1.26 hardware RNG is UNDEFINED at this increment).
// CEP:COST: create, destroy, and every lifecycle transition O(1) via the intrusive free list; export/import O(1); all allocation-free.
// CEP:EVIDENCE: unit tests in tests/process_tests.rs; Kani harnesses in src/proofs.rs; registry entries CS-c12, CS-c13.
// CEP:SECURITY: The process boundary of the authority model (design.md 3.2/9.1, TM-3); address-space ownership, thread management (design.md 3.3), and the scheduler (design.md 3.4) are UNDEFINED at this increment and are declared in the crate docs.
#[derive(Debug)]
pub struct ProcessTable<'a> {
    // Crate-visible for the CEP-SMT-01 transactionality state witness.
    pub(crate) slots: &'a mut [ProcEntry],
    pub(crate) allocated: u64,
    pub(crate) free_head: Option<u32>,
}

impl<'a> ProcessTable<'a> {
    /// Validates the backing store, initializes every slot, and builds the
    /// free chain.
    // CEP:ID: CS-c02
    // CEP:WHAT: Constructs a process table over a caller-provided slot backing store.
    // CEP:WHY: All structural validation happens once here so later operations rely on a proven-valid state; the fused initialization-and-chain pass discharges the no-phantom-process obligation for caller-supplied memory (design.md 0.3 analog of the capability table contract).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns ProcError::InvalidArgument for a zero-length backing store or one longer than u32::MAX slots (the identifier-encoding ceiling); no state exists on error.
    // CEP:ASSUMES: The caller owns the backing store exclusively for the table's lifetime; enforced by the mutable borrow.
    // CEP:COST: O(capacity) for the one-time initialization and free-chain pass; O(1) validation.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: a table over caller-supplied slots cannot guarantee a deterministic fresh state without writing every slot once; the construction performs exactly that pass (initialization fused with the reverse-order free-chain build) plus O(1) validation. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-proc test_table_initializes_backing, test_table_rejects_empty_backing.
    // CEP:SECURITY: Backing contents are untrusted; uninitialized memory must never surface as a live process.
    pub fn new(backing: &'a mut [ProcEntry]) -> Result<Self, ProcError> {
        if backing.is_empty() || backing.len() > u32::MAX as usize {
            return Err(ProcError::InvalidArgument);
        }
        let mut head: Option<u32> = None;
        for (index, slot) in backing.iter_mut().enumerate().rev() {
            *slot = ProcEntry::empty();
            slot.next_free = head;
            head = Some(index as u32);
        }
        Ok(Self {
            slots: backing,
            allocated: 0,
            free_head: head,
        })
    }

    /// Creates a process in the Ready state with credentials and a handle
    /// salt, and returns its identifier.
    // CEP:ID: CS-c03
    // CEP:WHAT: Allocates a process slot, stamps it Ready with the given credentials and handle salt, and returns the process identifier.
    // CEP:WHY: design.md 3.2 process creation and credentials; the salt is recorded at creation so capability handles exported to this process are domain-separated from every other process (threat model TM-3, ticket CIV-3 scope).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidArgument for a zero handle salt (a zero salt would make export the identity and disable isolation), TableFull when no slot is free; state is unchanged on error.
    // CEP:ASSUMES: The salt is kernel entropy; the hardware RNG interface (design.md 1.1.26) is UNDEFINED at this increment, so the caller supplies it.
    // CEP:COST: O(1); one free-list pop, six field writes, one accounting update.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: creating one process requires at least one slot write, one accounting update, and choosing a free slot; the free-list pop makes the choice O(1), so the implementation performs exactly the lower-bound work. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-proc test_create_returns_ready_pid, test_create_rejects_zero_salt, test_free_list_lifo_reuse.
    // CEP:SECURITY: A zero salt is rejected because export under a zero salt is the identity mapping, which would silently disable cross-process isolation (standards 66.1 silence is a defect).
    pub fn create(&mut self, credentials: u64, handle_salt: u64) -> Result<Pid, ProcError> {
        if handle_salt == 0 {
            return Err(ProcError::InvalidArgument);
        }
        let index = self.pop_free()?;
        let slot = &mut self.slots[index as usize];
        slot.state = ProcessState::Ready;
        slot.credentials = credentials;
        slot.exit_status = 0;
        slot.handle_salt = Some(handle_salt);
        slot.allocated = true;
        self.allocated += 1;
        Ok(Pid::pack(index, slot.generation))
    }

    /// Applies a lifecycle transition after resolving and validating it
    /// against the legal-transition predicate.
    // CEP:ID: CS-c04
    // CEP:WHAT: Resolves a process identifier and applies one lifecycle transition, refusing illegal transitions with a typed error.
    // CEP:WHY: design.md 3.2 requires suspension, resumption, and termination semantics as one machine; a single transition core keeps every named transition on one checked, provable path (standards 23.6.1 no duplicated checks).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidPid for out-of-range slot indices, PidEmpty for unallocated slots, StalePid for generation mismatches, IllegalTransition when the predicate refuses the transition; state is unchanged on every error path.
    // CEP:ASSUMES: The identifier is an untrusted u64; the predicate (ProcessState::can_transition) is the sole transition authority.
    // CEP:COST: O(1); three checks, one predicate call, one state write.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: a checked transition requires resolving the identifier (bounds, occupancy, generation), consulting the predicate, and one state write; the implementation performs exactly that. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-proc transition suite; Kani proof proof_process_state_machine_total.
    // CEP:SECURITY: The transition predicate is the lifecycle authority (design.md 3.2); bypassing it is impossible through the public API.
    pub fn transition(&mut self, pid: Pid, target: ProcessState) -> Result<(), ProcError> {
        let slot_index = pid.slot_index() as usize;
        if slot_index >= self.slots.len() {
            return Err(ProcError::InvalidPid);
        }
        if !self.slots[slot_index].allocated {
            return Err(ProcError::PidEmpty);
        }
        if self.slots[slot_index].generation != pid.generation() {
            return Err(ProcError::StalePid);
        }
        if !self.slots[slot_index].state.can_transition(target) {
            return Err(ProcError::IllegalTransition);
        }
        self.slots[slot_index].state = target;
        Ok(())
    }

    /// Terminates a process and records its exit status.
    // CEP:ID: CS-c05
    // CEP:WHAT: Resolves a process identifier, terminates the process, and records the exit status.
    // CEP:WHY: design.md 3.2 process termination and exit status; recording the status atomically with the state change keeps the final state and its reason one mutation (standards 66.7 forgotten cleanup).
    // CEP:STATUS: complete
    // CEP:FAILURE: Inherits transition's InvalidPid, PidEmpty, and StalePid classification exactly, plus IllegalTransition when the process is already terminated; state is unchanged on every error path.
    // CEP:ASSUMES: The exit status is unstructured kernel data; interpreting it is the caller's concern.
    // CEP:COST: O(1); transition plus one status write.
    // CEP:EVIDENCE: cargo test -p civ-proc test_exit_records_status, test_exit_twice_rejected.
    // CEP:SECURITY: The exit status is readable only while the slot holds the terminated process; destroy scrubs it.
    pub fn exit(&mut self, pid: Pid, exit_status: u64) -> Result<(), ProcError> {
        self.transition(pid, ProcessState::Terminated)?;
        let slot_index = pid.slot_index() as usize;
        self.slots[slot_index].exit_status = exit_status;
        Ok(())
    }

    /// Destroys a terminated process's slot; the identifier never resolves
    /// again.
    // CEP:ID: CS-c06
    // CEP:WHAT: Frees a terminated process's slot, advancing its generation so every outstanding identifier for it fails closed, and returns the slot index.
    // CEP:WHY: design.md 3.2 process destruction; advancing the generation makes every outstanding copy of the identifier stale and returning the slot to the free list allows reuse that still cannot match old identifiers, mirroring the capability table's revocation contract.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidPid, PidEmpty, or StalePid exactly as transition classifies, plus IllegalTransition when the process is not yet terminated (destroying a live process requires exit first, by design).
    // CEP:ASSUMES: Generation wrap after 2^32 destroys of one slot can alias a pre-wrap identifier with generation 0; the residual is recorded in threat model TM-3, not silently assumed.
    // CEP:COST: O(1); three checks, one generation advance, one free-list push.
    // CEP:EVIDENCE: cargo test -p civ-proc test_destroy_closes_pid, test_destroy_requires_terminated.
    // CEP:SECURITY: Destroy-closes-access mirrors the mandatory revocation proof (design.md 21); the Kani harness for the capability table's analog pins the generation mechanism.
    pub fn destroy(&mut self, pid: Pid) -> Result<u32, ProcError> {
        let slot_index = pid.slot_index() as usize;
        if slot_index >= self.slots.len() {
            return Err(ProcError::InvalidPid);
        }
        if !self.slots[slot_index].allocated {
            return Err(ProcError::PidEmpty);
        }
        if self.slots[slot_index].generation != pid.generation() {
            return Err(ProcError::StalePid);
        }
        if self.slots[slot_index].state != ProcessState::Terminated {
            return Err(ProcError::IllegalTransition);
        }
        let slot = &mut self.slots[slot_index];
        slot.generation = slot.generation.wrapping_add(1);
        slot.allocated = false;
        slot.state = ProcessState::Terminated;
        slot.credentials = 0;
        slot.exit_status = 0;
        slot.handle_salt = None;
        slot.next_free = self.free_head;
        self.free_head = Some(pid.slot_index());
        self.allocated -= 1;
        Ok(pid.slot_index())
    }

    /// Encodes a capability handle under a live process's salt for export
    /// across the process boundary.
    // CEP:ID: CS-c07
    // CEP:WHAT: Encodes a capability handle under the named process's handle salt and returns the encoded u64.
    // CEP:WHY: design.md 9.1 capability transfer crosses process boundaries; encoding under the destination process's salt domain-separates the handle so the same raw value presented under a different process's salt names a different capability or none at all (threat model TM-3, ticket CIV-3 scope).
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidPid, PidEmpty, or StalePid for unresolvable identifiers, NoSalt when the process carries no salt (terminated processes keep their salt; destroyed ones do not); state is unchanged on every error path.
    // CEP:ASSUMES: The salt is secret to the kernel and the owning process; the encoding is a bijective XOR mask over the raw handle.
    // CEP:COST: O(1); one XOR.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: domain separation of one value under one salt cannot take fewer than one masking operation; the implementation performs exactly one XOR. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-proc test_export_import_roundtrip, test_salt_isolates_processes; Kani proof proof_salt_isolates_handles.
    // CEP:SECURITY: The export path is the only sanctioned way a handle crosses a process boundary; the XOR mask is information-theoretically as strong as the salt's entropy (declared assumption: kernel entropy, design.md 1.1.26 pending).
    pub fn export_handle(&self, pid: Pid, handle: Handle) -> Result<u64, ProcError> {
        let slot_index = pid.slot_index() as usize;
        if slot_index >= self.slots.len() {
            return Err(ProcError::InvalidPid);
        }
        if !self.slots[slot_index].allocated {
            return Err(ProcError::PidEmpty);
        }
        if self.slots[slot_index].generation != pid.generation() {
            return Err(ProcError::StalePid);
        }
        let salt = self.slots[slot_index].handle_salt;
        match salt {
            Some(salt) => Ok(handle.as_raw() ^ salt),
            None => Err(ProcError::NoSalt),
        }
    }

    /// Decodes a raw value under a live process's salt into the capability
    /// handle it names for that process.
    // CEP:ID: CS-c08
    // CEP:WHAT: Decodes a raw value under the named process's handle salt into a capability handle.
    // CEP:WHY: The import side of design.md 9.1 capability transfer; decoding under the presenting process's salt makes a handle exported to another process resolve to a different capability value, failing closed at the capability boundary instead of executing the intended authority.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidPid, PidEmpty, or StalePid for unresolvable identifiers, NoSalt when the process carries no salt; the decoded handle itself is validated at use by the capability table.
    // CEP:ASSUMES: The raw value is untrusted; import only unmasks, it does not authorize (the capability table's lookup fails closed).
    // CEP:COST: O(1); one XOR.
    // CEP:OPTIMAL: lower-bound optimal
    // CEP:OPTPROOF: symmetric to export_handle; one masking operation is the lower bound for undoing one mask. Benchmark receipt pending the CIV-4 hardware contract (ticket CEP-91).
    // CEP:EVIDENCE: cargo test -p civ-proc test_export_import_roundtrip, test_salt_isolates_processes; Kani proof proof_salt_isolates_handles.
    // CEP:SECURITY: Import validates the presenter, not the handle; the handle's validity remains the capability table's fail-closed lookup (TM-3).
    pub fn import_handle(&self, pid: Pid, raw: u64) -> Result<Handle, ProcError> {
        let slot_index = pid.slot_index() as usize;
        if slot_index >= self.slots.len() {
            return Err(ProcError::InvalidPid);
        }
        if !self.slots[slot_index].allocated {
            return Err(ProcError::PidEmpty);
        }
        if self.slots[slot_index].generation != pid.generation() {
            return Err(ProcError::StalePid);
        }
        let salt = self.slots[slot_index].handle_salt;
        match salt {
            Some(salt) => Ok(Handle::from_raw(raw ^ salt)),
            None => Err(ProcError::NoSalt),
        }
    }

    /// Resolves a process identifier to its lifecycle state and credentials.
    // CEP:ID: CS-c09
    // CEP:WHAT: Resolves a process identifier to its state and credentials, failing closed on anything else.
    // CEP:WHY: design.md 3.2 process credentials and debugging need a checked resolution; one fail-closed resolution keeps the identifier contract identical to the capability table's lookup.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns InvalidPid, PidEmpty, or StalePid; no other outcome exists for any u64 identifier.
    // CEP:ASSUMES: The identifier is an untrusted u64; no assumption is made about its provenance.
    // CEP:COST: O(1); one bounds check, one occupancy check, one generation compare.
    // CEP:EVIDENCE: cargo test -p civ-proc test_lookup_fail_closed, test_stale_pid_fails_closed; Kani proof proof_process_state_machine_total.
    // CEP:SECURITY: Identifier forgery resistance mirrors TM-3: any u64 either resolves correctly or fails closed.
    pub fn lookup(&self, pid: Pid) -> Result<(ProcessState, u64), ProcError> {
        let slot_index = pid.slot_index() as usize;
        if slot_index >= self.slots.len() {
            return Err(ProcError::InvalidPid);
        }
        if !self.slots[slot_index].allocated {
            return Err(ProcError::PidEmpty);
        }
        if self.slots[slot_index].generation != pid.generation() {
            return Err(ProcError::StalePid);
        }
        let slot = &self.slots[slot_index];
        Ok((slot.state, slot.credentials))
    }

    /// The exit status of a terminated process.
    // CEP:WHAT: Resolves a process identifier to the recorded exit status.
    // CEP:WHY: design.md 3.2 process exit status; a dedicated accessor keeps the status readable only for the terminated process it belongs to.
    // CEP:STATUS: complete
    // CEP:FAILURE: Inherits lookup's classification exactly, plus IllegalTransition when the process has not exited.
    // CEP:ASSUMES: none beyond lookup.
    // CEP:COST: O(1); lookup plus one comparison.
    // CEP:EVIDENCE: cargo test -p civ-proc test_exit_records_status.
    pub fn exit_status(&self, pid: Pid) -> Result<u64, ProcError> {
        let (state, _) = self.lookup(pid)?;
        if state != ProcessState::Terminated {
            return Err(ProcError::IllegalTransition);
        }
        Ok(self.slots[pid.slot_index() as usize].exit_status)
    }

    /// Complete read-only state witness for the CEP-SMT-01 transactionality
    /// property.
    // CEP:WHAT: Returns the complete table state as a read-only snapshot (counter, free-head, slot slice).
    // CEP:WHY: The CEP-SMT-01 transactionality property compares S1 == S0 over every mutable field; integration tests sit outside the crate boundary, so one total read-only witness keeps the property checkable without exposing any mutation.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The witness is read-only; callers can compare but not mutate.
    // CEP:COST: O(1); one tuple of existing references.
    // CEP:EVIDENCE: cargo test -p civ-proc transition error-path tests.
    #[inline]
    pub fn state(&self) -> (u64, Option<u32>, &[ProcEntry]) {
        (self.allocated, self.free_head, self.slots)
    }

    /// Popcount-style witness: counts allocated process slots by direct
    /// inspection, independently of the counter.
    // CEP:WHAT: Counts allocated process slots by direct inspection, independent of the accounting counter.
    // CEP:WHY: The two-source witness discipline (standards 66.1) makes counter drift detectable corruption, not silent failure; the sibling capability table exposes the identical witness.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total function.
    // CEP:ASSUMES: none.
    // CEP:COST: O(capacity); one occupancy test per slot.
    // CEP:EVIDENCE: cargo test -p civ-proc test_stats_consistency.
    pub fn allocated_popcount(&self) -> u64 {
        let mut count = 0;
        for slot in self.slots.iter() {
            if slot.allocated {
                count += 1;
            }
        }
        count
    }

    /// Number of live process slots.
    // CEP:WHAT: Returns the allocated-process accounting counter.
    // CEP:WHY: Resource accounting (design.md 3.2 process resource accounting) needs the live count without touching table internals.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: The counter is maintained by construction and the tests' popcount witness.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-proc test_stats_consistency.
    #[inline]
    pub const fn allocated_count(&self) -> u64 {
        self.allocated
    }

    /// Total slot capacity of the backing store.
    // CEP:WHAT: Returns the table's slot capacity.
    // CEP:WHY: Accounting and exhaustion tests need the capacity; deriving it from the backing store keeps one source of truth.
    // CEP:STATUS: complete
    // CEP:FAILURE: none; total accessor.
    // CEP:ASSUMES: none.
    // CEP:COST: O(1).
    // CEP:EVIDENCE: cargo test -p civ-proc test_stats_consistency.
    #[inline]
    pub const fn capacity(&self) -> u64 {
        self.slots.len() as u64
    }

    /// Pops the free-list head; `None` classifies as a full table.
    // CEP:WHAT: Removes and returns the free-list head slot index.
    // CEP:WHY: The intrusive free list makes free-slot choice O(1); one pop primitive keeps create on a single shared, provable path, mirroring the capability table's design.
    // CEP:STATUS: complete
    // CEP:FAILURE: Returns TableFull when the list is empty; leaves state unchanged.
    // CEP:ASSUMES: free_head is None exactly when no slot is free; enforced by construction, pop/push pairing, and the test suite's chain-walk witness.
    // CEP:COST: O(1); two loads and two stores.
    // CEP:EVIDENCE: cargo test -p civ-proc test_free_list_lifo_reuse, test_stats_consistency.
    fn pop_free(&mut self) -> Result<u32, ProcError> {
        let index = match self.free_head {
            Some(index) => index,
            None => return Err(ProcError::TableFull),
        };
        self.free_head = self.slots[index as usize].next_free;
        Ok(index)
    }
}
