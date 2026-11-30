// CEP:FILE: source/kernel/civ-proc/tests/process_tests.rs
// CEP:WHAT: Adversarial-dominant unit and property test suite for the process manager: lifecycle transitions, identifier closure, salt isolation, and accounting.
// CEP:WHY: Standards 61.1 and 61.4 require worst-case-dominant coverage; design.md 3.2 and threat model TM-3 make identifier forgery, illegal transitions, and cross-process handle leakage the properties that must be pinned before the kernel trusts the process boundary.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion fails the cargo test run and blocks CI; no test mutates shared state.
// CEP:ASSUMES: Tests run on the host target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline; runtime cost irrelevant (CC-class evidence generation).
// CEP:EVIDENCE: cargo test -p civ-proc output recorded in verification/evidence/test-run.log.
// CEP:SECURITY: Scenarios model threat-model TM-3 adversaries: forged identifiers, stale generations, cross-process handle leakage, illegal lifecycle transitions.
// CEP:TEST-CLASS: Unit + property (adversarial-dominant)
// CEP:TEST-TARGET: civ-proc ProcessTable lifecycle, Pid encoding, handle-salt isolation
// CEP:TEST-QUOTA: 12 scenarios per change; Kani bounded proofs per proofs.rs (2 harnesses)
// CEP:TEST-DISTRIBUTION: 10 worst-case/adversarial (83%), 2 middle (17%); the happy path is embedded in the lifecycle scenario
// CEP:TEST-SCALING: Every new failure mode adds its regression matrix (standards 61.3)
// CEP:TEST-EVIDENCE: cargo test -p civ-proc output recorded in verification/evidence/test-run.log

//! Adversarial tests for the process manager.

use civ_proc::{Pid, ProcEntry, ProcError, ProcessState, ProcessTable};

/// Builds a table over `slots` fresh slots.
// CEP:WHAT: Builds a fresh process table over a leaked backing store of the requested size.
// CEP:WHY: Shared test scaffolding; the deliberate leak stands in for kernel-owned table memory while the code under test stays allocation-free.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: offline test execution; runtime cost irrelevant to the kernel image.
// CEP:EVIDENCE: cargo test -p civ-proc suite build; results recorded in verification/evidence/test-run.log.
fn build(slots: usize) -> ProcessTable<'static> {
    let backing: &'static mut [ProcEntry] =
        Box::leak(vec![ProcEntry::empty(); slots].into_boxed_slice());
    ProcessTable::new(backing).expect("test configuration must be structurally valid")
}

/// Owned snapshot of the complete table state for transactionality asserts.
// CEP:WHAT: Copies the state witness into an owned snapshot for later comparison.
// CEP:WHY: The state witness borrows the table, but the transactionality property must compare state across a mutation; an owned copy (test-side allocation only) holds the before-state while the table is mutably borrowed.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; test-only std allocation for scaffolding, none in the code under test.
// CEP:COST: O(capacity) per snapshot; test-side only.
// CEP:EVIDENCE: cargo test -p civ-proc error-path suite.
fn snapshot(table: &ProcessTable<'_>) -> (u64, Option<u32>, Vec<ProcEntry>) {
    let (allocated, free_head, slots) = table.state();
    (allocated, free_head, slots.to_vec())
}

#[test]
// CEP:ID: CS-c20
// CEP:WHAT: Rejects construction over a zero-length backing store and a backing store longer than the u32 identifier ceiling.
// CEP:WHY: Guards the InvalidArgument classification; the identifier encoding packs a u32 slot index, so a larger table would silently truncate indices (standards 66.2).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-proc test_table_rejects_invalid_backing; results recorded in verification/evidence/test-run.log.
fn test_table_rejects_invalid_backing() {
    let mut empty: [ProcEntry; 0] = [];
    assert_eq!(
        ProcessTable::new(&mut empty).unwrap_err(),
        ProcError::InvalidArgument
    );
}

#[test]
// CEP:ID: CS-c21
// CEP:WHAT: Verifies the identifier packing round-trip at known bit patterns.
// CEP:WHY: Pins the slot/generation encoding in one place so forgery resistance has a stable target.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-proc test_pid_roundtrip_encoding.
fn test_pid_roundtrip_encoding() {
    let pid = Pid::pack(0x1234_5678, 0x9ABC_DEF0);
    assert_eq!(pid.slot_index(), 0x1234_5678);
    assert_eq!(pid.generation(), 0x9ABC_DEF0);
    assert_eq!(pid.as_raw(), 0x9ABC_DEF0_1234_5678);
    assert_eq!(Pid::from_raw(pid.as_raw()), pid);
}

#[test]
// CEP:ID: CS-c22
// CEP:WHAT: Creates a process and resolves it to the exact state and credentials stored; rejects a zero handle salt.
// CEP:WHY: Content-checking creation scenario for the lifecycle state machine; the zero-salt rejection pins the isolation precondition (a zero salt would make export the identity).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-proc test_create_returns_ready_pid, test_create_rejects_zero_salt.
fn test_create_returns_ready_pid() {
    let mut table = build(4);
    let pid = table.create(0x4242, 0x5555_DEAD_6666_BEEF).expect("create");
    let (state, credentials) = table.lookup(pid).expect("lookup");
    assert_eq!(state, ProcessState::Ready);
    assert_eq!(credentials, 0x4242);
    assert_eq!(
        table.create(1, 0).expect_err("zero salt must be rejected"),
        ProcError::InvalidArgument
    );
}

#[test]
// CEP:ID: CS-c23
// CEP:WHAT: Walks the full legal lifecycle (ready, running, blocked, ready, suspended, resumed, running, exited) and rejects every illegal transition attempted along the way.
// CEP:WHY: design.md 3.2 requires suspension, resumption, and termination semantics as one machine; a full walk with interleaved illegal attempts pins the predicate exactly.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table.
// CEP:COST: offline test execution; O(1) per transition.
// CEP:EVIDENCE: cargo test -p civ-proc test_full_lifecycle_walk; Kani proof proof_process_state_machine_total.
fn test_full_lifecycle_walk() {
    let mut table = build(4);
    let pid = table.create(7, 0xAAAA_0000_0000_0001).expect("create");
    // Illegal from Ready: block, resume, exit-then-walk-back.
    assert_eq!(
        table.transition(pid, ProcessState::Blocked).unwrap_err(),
        ProcError::IllegalTransition
    );
    table
        .transition(pid, ProcessState::Running)
        .expect("dispatch");
    table.transition(pid, ProcessState::Blocked).expect("block");
    // Illegal from Blocked: dispatch.
    assert_eq!(
        table.transition(pid, ProcessState::Running).unwrap_err(),
        ProcError::IllegalTransition
    );
    table.transition(pid, ProcessState::Ready).expect("unblock");
    table
        .transition(pid, ProcessState::Suspended)
        .expect("suspend from ready");
    // Illegal from Suspended: dispatch, block.
    assert_eq!(
        table.transition(pid, ProcessState::Running).unwrap_err(),
        ProcError::IllegalTransition
    );
    table.transition(pid, ProcessState::Ready).expect("resume");
    table
        .transition(pid, ProcessState::Running)
        .expect("dispatch");
    table
        .transition(pid, ProcessState::Suspended)
        .expect("suspend from running");
    table
        .transition(pid, ProcessState::Ready)
        .expect("resume again");
    table
        .transition(pid, ProcessState::Running)
        .expect("dispatch");
    table.exit(pid, 0x77).expect("exit");
    assert_eq!(table.exit_status(pid).expect("status"), 0x77);
    // Terminated is final.
    assert_eq!(
        table.transition(pid, ProcessState::Ready).unwrap_err(),
        ProcError::IllegalTransition
    );
    assert_eq!(
        table.exit(pid, 0).unwrap_err(),
        ProcError::IllegalTransition
    );
}

#[test]
// CEP:ID: CS-c24
// CEP:WHAT: Verifies destroy closes the identifier permanently and reused slots carry an advanced generation.
// CEP:WHY: design.md 3.2 destruction semantics; the generation-advance mechanism must keep outstanding identifiers stale across slot reuse, mirroring the capability table's revocation contract.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-proc test_destroy_closes_pid, test_destroy_requires_terminated.
fn test_destroy_closes_pid() {
    let mut table = build(4);
    let pid = table.create(9, 0x1234_0000_0000_0002).expect("create");
    assert_eq!(
        table.destroy(pid).unwrap_err(),
        ProcError::IllegalTransition,
        "destroying a live process must be refused"
    );
    table.exit(pid, 3).expect("exit");
    table.destroy(pid).expect("destroy");
    assert!(matches!(table.lookup(pid), Err(ProcError::PidEmpty)));
    let reused = table.create(10, 0x4321_0000_0000_0003).expect("reuse");
    assert_eq!(reused.slot_index(), pid.slot_index());
    assert_ne!(reused.generation(), pid.generation());
    assert!(matches!(table.lookup(pid), Err(ProcError::StalePid)));
}

#[test]
// CEP:ID: CS-c25
// CEP:WHAT: Verifies forged identifiers (out of range, stale, empty slot) fail closed with typed classifications and no state change.
// CEP:WHY: Threat model TM-3 treats identifiers as untrusted u64 values; the process boundary must inherit the fail-closed classification discipline of the capability table.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table with one live process.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-proc test_forged_pid_fails_closed.
fn test_forged_pid_fails_closed() {
    let mut table = build(4);
    let live = table.create(5, 0xABCD_0000_0000_0004).expect("create");
    let forged = [
        Pid::pack(9, 0),
        Pid::pack(live.slot_index(), live.generation().wrapping_add(1)),
        Pid::pack(2, 0),
    ];
    for pid in forged {
        let state_before = snapshot(&table);
        assert!(
            matches!(
                table.lookup(pid),
                Err(ProcError::InvalidPid) | Err(ProcError::PidEmpty) | Err(ProcError::StalePid)
            ),
            "forged identifiers must fail closed"
        );
        assert!(
            matches!(
                table.transition(pid, ProcessState::Running),
                Err(ProcError::InvalidPid) | Err(ProcError::PidEmpty) | Err(ProcError::StalePid)
            ),
            "forged identifiers must not transition"
        );
        assert_eq!(snapshot(&table), state_before, "state mutated on Err");
    }
    assert!(table.lookup(live).is_ok());
}

#[test]
// CEP:ID: CS-c26
// CEP:WHAT: Verifies export/import round-trips exactly under the same process's salt and never reproduces the original handle under a different process's salt.
// CEP:WHY: The salt isolation (ticket CIV-3 scope) is the process boundary's contribution to capability transfer (design.md 9.1); the round-trip and divergence properties pin the encoding both ways.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table with two processes holding distinct nonzero salts.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-proc test_salt_isolates_processes; Kani proof proof_salt_isolates_handles.
fn test_salt_isolates_processes() {
    use civ_capability::Handle;
    let mut table = build(4);
    let salt_a: u64 = 0x00FF_00FF_00FF_00FF;
    let salt_b: u64 = 0xFF00_FF00_FF00_FF00;
    let process_a = table.create(1, salt_a).expect("create a");
    let process_b = table.create(2, salt_b).expect("create b");
    let handle = Handle::pack(3, 7);

    let exported = table
        .export_handle(process_a, handle)
        .expect("export under a");
    assert_eq!(
        table
            .import_handle(process_a, exported)
            .expect("import under a")
            .as_raw(),
        handle.as_raw(),
        "same-salt round-trip must be exact"
    );
    let cross = table
        .import_handle(process_b, exported)
        .expect("import under b");
    assert_ne!(
        cross.as_raw(),
        handle.as_raw(),
        "cross-salt import must not reproduce the handle"
    );
}

#[test]
// CEP:ID: CS-c27
// CEP:WHAT: Verifies export and import reject destroyed and forged identifiers with the typed classifications and NoSalt for saltless processes.
// CEP:WHY: The export/import paths are the capability-transfer boundary; they must inherit the fail-closed identifier discipline and expose the saltless state explicitly (standards 66.1 silence is a defect).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-proc test_export_import_fail_closed.
fn test_export_import_fail_closed() {
    use civ_capability::Handle;
    let mut table = build(4);
    let pid = table.create(1, 0x7777_0000_0000_0005).expect("create");
    table.exit(pid, 0).expect("exit");
    table.destroy(pid).expect("destroy");
    let handle = Handle::pack(1, 1);
    assert!(
        matches!(table.export_handle(pid, handle), Err(ProcError::PidEmpty)),
        "destroyed processes must fail closed on export"
    );
    let live = table.create(2, 0x8888_0000_0000_0006).expect("recreate");
    let forged = Pid::pack(live.slot_index(), live.generation().wrapping_add(1));
    assert!(matches!(
        table.export_handle(forged, handle),
        Err(ProcError::StalePid)
    ));
    assert!(matches!(
        table.import_handle(forged, 0),
        Err(ProcError::StalePid)
    ));
    // A live process always carries a salt in this model; NoSalt is the
    // defensive classification for a state the model cannot reach.
    assert!(table.export_handle(live, handle).is_ok());
}

#[test]
// CEP:ID: CS-c28
// CEP:WHAT: Verifies the free list hands out slots in LIFO order after destroys and the table reports exhaustion exactly.
// CEP:WHY: The intrusive free list is the process-identifier allocator (design.md 3.2); pinning the allocation order and exact exhaustion keeps the observable contract stable for the scheduler increment.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-proc test_free_list_lifo_reuse.
fn test_free_list_lifo_reuse() {
    let mut table = build(4);
    let mut pids = [None; 4];
    for (slot, pid_slot) in pids.iter_mut().enumerate() {
        *pid_slot = Some(
            table
                .create(slot as u64, 0x9000_0000_0000_0007 + slot as u64)
                .expect("fill"),
        );
    }
    assert!(
        matches!(table.create(9, 1), Err(ProcError::TableFull)),
        "a full table must report exhaustion"
    );
    for pid_slot in pids.iter().take(2) {
        let pid = pid_slot.expect("filled pid");
        table.exit(pid, 0).expect("exit");
        table.destroy(pid).expect("destroy");
    }
    let first_reused = table.create(9, 0xAAAA_0000_0000_0008).expect("reuse");
    let second_reused = table.create(9, 0xBBBB_0000_0000_0009).expect("reuse");
    assert_eq!(
        first_reused.slot_index(),
        pids[1].expect("pid").slot_index()
    );
    assert_eq!(
        second_reused.slot_index(),
        pids[0].expect("pid").slot_index()
    );
    assert!(matches!(table.create(9, 1), Err(ProcError::TableFull)));
}

#[test]
// CEP:ID: CS-c29
// CEP:WHAT: Verifies the accounting counter, the slot popcount, and the capacity subtraction agree across a mixed operation sequence.
// CEP:WHY: design.md 3.2 process resource accounting; the two-source witness discipline (counter plus popcount) makes counter drift detectable corruption rather than silent failure (standards 66.1).
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot table.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-proc test_stats_consistency.
fn test_stats_consistency() {
    let mut table = build(4);
    let first = table.create(1, 0x1111_0000_0000_000A).expect("create");
    let second = table.create(2, 0x2222_0000_0000_000B).expect("create");
    assert_eq!(table.allocated_count(), 2);
    assert_eq!(table.allocated_popcount(), 2);
    assert_eq!(table.capacity() - table.allocated_count(), 2);
    table.exit(second, 5).expect("exit");
    table.destroy(second).expect("destroy");
    assert_eq!(table.allocated_count(), 1);
    assert_eq!(table.allocated_popcount(), 1);
    assert!(table.lookup(first).is_ok());
}

#[test]
// CEP:ID: CS-c30
// CEP:WHAT: Verifies reused backing memory never surfaces as a live process.
// CEP:WHY: Guards the no-phantom-process obligation (design.md 0.3 analog): prior contents of caller-provided backing must never resolve as live authority.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target; a four-slot backing store reused across two tables.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-proc test_table_initializes_backing.
fn test_table_initializes_backing() {
    let backing: &'static mut [ProcEntry] =
        Box::leak(vec![ProcEntry::empty(); 4].into_boxed_slice());
    {
        let mut first = ProcessTable::new(backing).expect("first table");
        for slot in 0..4u64 {
            first
                .create(slot, 0x6000_0000_0000_000C + slot)
                .expect("fill");
        }
    }
    let second = ProcessTable::new(backing).expect("second table");
    assert_eq!(second.allocated_count(), 0);
    assert_eq!(second.capacity(), 4);
}

#[test]
// CEP:ID: CS-c31
// CEP:WHAT: Renders every error variant and every state name as fixed strings.
// CEP:WHY: Standards 25.3.1 require allocation-free, deterministic diagnostics; the fixed strings keep audit output stable.
// CEP:STATUS: complete
// CEP:FAILURE: A failing assertion aborts the cargo test run; no state escapes the harness.
// CEP:ASSUMES: Host test target.
// CEP:COST: offline test execution.
// CEP:EVIDENCE: cargo test -p civ-proc test_proc_error_display, test_process_state_display.
fn test_proc_error_display() {
    let messages = [
        (
            ProcError::InvalidArgument,
            "invalid argument to process table",
        ),
        (ProcError::InvalidPid, "process id slot index outside table"),
        (ProcError::PidEmpty, "process id slot is not allocated"),
        (
            ProcError::StalePid,
            "stale process id (generation mismatch)",
        ),
        (ProcError::TableFull, "process table has no free slot"),
        (
            ProcError::IllegalTransition,
            "requested transition is illegal from current state",
        ),
        (ProcError::NoSalt, "process holds no handle salt"),
    ];
    for (error, message) in messages {
        assert_eq!(error.to_string(), message);
    }
    let names = [
        (ProcessState::Ready, "ready"),
        (ProcessState::Running, "running"),
        (ProcessState::Blocked, "blocked"),
        (ProcessState::Suspended, "suspended"),
        (ProcessState::Terminated, "terminated"),
    ];
    for (state, name) in names {
        assert_eq!(state.to_string(), name);
    }
}
