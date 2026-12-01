# civ-exn test_panic_record_mapping_and_detail

Function ID: CS-c91 (domain CS)

## Tier 1: Beginner

The crash-recorder mapping matrix: the machine-check context in kernel
mode yields NmiReserved and records MachineCheck with the vector and
nested flag packed; the double-fault context in kernel mode with nesting
yields FatalKernel and records DoubleFault with the verdict discriminant
packed; the NMI records UnsupportedFeature; the VMM-communication vector
records UnsupportedFeature; the reserved and general-protection vectors
record CorruptState; the page-fault context sets the presence flag; a
non-fatal verdict fails closed to CorruptState; the custom constructor
round-trips; and for_fault is deterministic.

## Tier 2: Silicon Reality

The verdicts under test are derived from the policy where the policy can
produce them (NmiReserved from the machine-check context, FatalKernel from
the nested double fault), and synthetic where the recorder's total domain
exceeds the policy's range (the explicit DeliverToUser call that must fail
closed, because delivery verdicts never reach the recorder). The token
assertions decode the packed fields with the published layout constants
(vector mask, verdict shift, nested bit, presence bit), so a layout change
without a constant update fails the test. The reason table pinned here is
the design.md 17.1 subset: the NMI records UnsupportedFeature because the
reason set has no NMI member and the NMI subsystem is UNDEFINED at this
increment. This test is the host mirror of Kani harness CS-b41, which
proves the same mapping over symbolic inputs.

## Silent Failure Checklist

1. Fallbacks: none; every scenario asserts the exact reason and token fields; the non-fatal arm asserts the fail-closed CorruptState.
2. Truncation: the token fields are decoded with the published 8-bit and single-bit constants, so any field narrower than its layout fails.
3. Wrapping: none; the token is checked with masked reads.
4. Error codes: none; the misuse signal is the CorruptState reason asserted directly.
