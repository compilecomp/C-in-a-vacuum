# civ-exn test_policy_fatal_and_reserved_paths

Function ID: CS-c86 (domain CS)

## Tier 1: Beginner

The fatal routing sweep over eight vectors: the NMI and machine-check
vectors return NmiReserved in every mode and nesting state; the abort
vectors (double fault, hypervisor injection, security) and the reserved
vectors (15, 22, 31) return FatalKernel in every mode and nesting
state.

## Tier 2: Silicon Reality

Eight vectors by four mode/nesting combinations exhaust the fatal-side
inputs that the mode and nesting guards of the user path do not cover: the
vector-driven rules. The NMI and machine check route to the fatal path
through their own entry frames because no NMI subsystem exists at this
increment (design.md 3.7 NMI handling is UNDEFINED; the IST/TSS stack
switching those entries need is ticket CEP-113). Aborts are unrecoverable
in either mode (the double fault is the design.md 17.1 instance), and
reserved vectors signal corrupt state in either mode (an architecturally
unassigned vector firing means the vector table or the hardware cannot be
trusted). Machine-check semantics follow Intel 64 and IA-32 Architectures
Software Developer's Manual, Volume 3, Chapter 15, "Machine-Check
Architecture".

## Silent Failure Checklist

1. Fallbacks: none; every combination asserts the exact verdict.
2. Truncation: none; all eight vectors across all four mode/nesting combinations.
3. Wrapping: none; comparisons only.
4. Error codes: none; the contexts are in range by construction.
