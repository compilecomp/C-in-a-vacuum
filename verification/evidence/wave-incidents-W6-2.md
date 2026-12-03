// CEP:FILE: verification/evidence/wave-incidents-W6-2.md
// CEP:WHAT: The W6-2 wave record: the civ-sched hierarchical boost increment (ticket CEP-94, closed), the CEP-93 scope-out, and the incident disclosures (two sandbox recycles during the wave, two agent-launch failures with no detached execution, and the orchestrator's direct implementation).
// CEP:WHY: Standards 65.7 (never fake evidence) and 66 (no silent deviations) require the wave's process deviations recorded where the increment's claims can be audited; the commit-every-wave policy is what kept every earlier increment safe through the recycles, and this record is the proof.
// CEP:CLASS: CC
// CEP:STATUS: complete
// CEP:FAILURE: none; record only.
// CEP:ASSUMES: The incidents are reported from the orchestrator's session log of 2026-12-03.
// CEP:COST: cold; documentation maintenance only.
// CEP:EVIDENCE: git history f4e0336 and its parent 59a125a; the gates recorded in that commit's message.
// CEP:SECURITY: record contains no secrets.

# W6-2 wave record — civ-sched hierarchical boost (CEP-94)

## Ticket disposition

- CEP-94: CLOSED. boost_all distributes the whole population across the top
  levels: the boost concatenation (level 0's FIFO, then level 1's, ... to the
  bottom) is re-chunked into CAPACITY_PER_LEVEL-sized chunks from level 0 down,
  implemented with a monotonic destination cursor (each thread moves to the
  shallowest level with room; when the cursor reaches the source level the
  remaining threads stay, which is exactly their correct chunk position).
  Per-level FIFO is preserved, the multiset and the runnable counter are
  conserved, and the operation is total over every reachable queue state. The
  BoostOverflow variant is removed from the SchedError closed set, the
  starvation bound is re-derived as W = B + (P - 1) * Q unconditional on the
  population, and the boost matrix covers the below-, at-, and above-capacity
  families including the strict-priority drain of the overflow chunk behind
  the full level-zero chunk.
- CEP-93 (O(1) membership): remains OPEN; scoped out of this wave. The task
  brief survives at the orchestrator's workspace and the ticket row is
  unchanged.

## Incidents

1. Sandbox recycle at 08:42 UTC wiped the local clone (the first wave of the
   session had already been pushed; recovery was a fresh clone of origin/main
   59a125a). No work was lost because of the commit-and-push-every-wave
   directive.
2. Agent launches for W6-2 (two attempts) failed with context deadlines and,
   unlike the W5-R and W6-1 launches, produced no detached execution; the
   orchestrator implemented the ticket directly.
3. Sandbox recycle at 09:38 UTC wiped the toolchain while keeping the working
   tree; the five modified civ-sched files survived uncommitted, the toolchain
   was reinstalled, and all gates were re-run from scratch before the commit.

## Bugs found and fixed (test-side)

The first draft of the overflow-chunk drain asserted the overflow thread as
the second dequeue, but strict priority drains the full level-zero chunk
first; the test now drains the 64-thread chunk and then the overflow thread.

## Gates (CARGO_TARGET_DIR=target-W6-2)

cargo fmt -p civ-sched exit 0; cargo clippy -p civ-sched --all-targets --
-D warnings exit 0; cargo test -p civ-sched exit 0 (10 passed, 0 failed);
cargo doc -p civ-sched --no-deps --document-private-items exit 0;
cargo run -p cep_lint -- source/kernel/civ-sched exit 0 (zero severity-0/1
findings).
