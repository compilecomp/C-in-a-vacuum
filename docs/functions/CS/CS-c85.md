# civ-exn test_policy_user_delivery_paths

Function ID: CS-c85 (domain CS)

## Tier 1: Beginner

The positive delivery path and its three guards: for six representative
deliverable vectors (divide error, debug, breakpoint, invalid opcode,
general protection, page fault) a user-mode, non-nested exception returns
DeliverToUser; the same page-fault context with nesting returns
FatalKernel; in kernel mode it returns FatalKernel; and attaching decoded
page-fault information does not change the verdict.

## Tier 2: Silicon Reality

The guards are the routing contract of design.md 3.7 user exception
delivery: only user-mode, non-nested, deliverable-class exceptions reach
the user path, and the decoded page-fault bits are payload for the
delivery content, never a verdict input (the payload-invariance assertion
compares the verdict with and without the decoded record). The six
representatives cover both deliverable classes (fault and trap) and the
page-fault vector specifically, since it is the only vector that can carry
a decoded record. The delivery pipeline that consumes DeliverToUser (user
frame construction, register context patching, signal numbering) is
ticket CEP-114 and is UNDEFINED at this increment; this test pins the
decision the pipeline will consume.

## Silent Failure Checklist

1. Fallbacks: none; each representative asserts the exact verdict, not a set membership.
2. Truncation: none; six full decisions plus three guards.
3. Wrapping: none; the policy performs comparisons only.
4. Error codes: none from decide; the context constructor is exercised through its Ok arm here (the Err arms are pinned in test_fault_context_fail_closed).
