# civ-exn test_policy_total_sweep_no_contained_retry

Function ID: CS-c87 (domain CS)

## Tier 1: Beginner

The exhaustive host sweep: all 32 vectors, both modes, both nesting
values. Every verdict is one of the three non-empty members of the closed
set; ContainedRetry never appears; kernel mode and nesting never deliver;
DeliverToUser appears only for user-mode, non-nested, deliverable-class
vectors; and every decision is deterministic on a repeat call.

## Tier 2: Silicon Reality

This is the host mirror of Kani harness CS-b39 over the same input
space (32 vectors by 2 modes by 2 nesting values). The
never-ContainedRetry assertion is the design.md 17.3 rule made executable:
no contained kernel fault exists in v1, so no recovery path may be
claimed. The only-if-deliverable assertion (the sweep checks the class
when it sees DeliverToUser) is the inverse guard of the
never-deliver-for-non-deliverable property. Together with
test_policy_user_delivery_paths and test_policy_fatal_and_reserved_paths,
this sweep covers the policy's entire decision table; any code change that
adds, removes, or reorders a rule fails at least one of the three.

## Silent Failure Checklist

1. Fallbacks: none; every combination asserts closed-set membership and the specific guards.
2. Truncation: none; the full 32-vector table is swept.
3. Wrapping: none; the sweep increments an index.
4. Error codes: none; all swept vectors are in range.
