# civ-exn test_counters_limit_storm_and_transactional

Function ID: CS-c89 (domain CS)

## Tier 1: Beginner

The fault-storm lifecycle: one thread is driven to the limit of sixteen
records; the next record refuses with TooManyFaults and the count stays at
the limit; reset frees the slot and the next record restarts at one;
resetting an unknown token (u64::MAX) refuses with NotRegistered; filling
all three slots makes a new token refuse with RegistryFull while the
existing counts are unchanged; and a full registry still serves live
tokens.

## Tier 2: Silicon Reality

This is the host mirror of Kani harness CS-b40 plus the two refusal
modes the bounded proof does not model (RegistryFull and the
full-registry live-token increment). The transactionality assertions read
the counts after every refusal, so a refusal that mutated state would fail
the test immediately. The full-registry live-token case matters because
exhaustion must not lock out the threads already being tracked. The
consumer obligation is documented in the API: on TooManyFaults the process
manager terminates the process (fault-storm termination, design.md 17.1);
the registry only refuses. The backing is caller-provided (three slots
here), matching the construction contract of CS-a109.

## Silent Failure Checklist

1. Fallbacks: none; every refusal is a typed error with a state assertion.
2. Truncation: none; counts are u16 with a limit of 16.
3. Wrapping: none; the count saturates at the limit by the guarded increment.
4. Error codes: TooManyFaults, NotRegistered, and RegistryFull each asserted with unchanged state.
