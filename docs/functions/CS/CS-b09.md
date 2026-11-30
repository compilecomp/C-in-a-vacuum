# test_cascade_siblings_survive

Function ID: CS-b09 (domain CS)

## Tier 1: Beginner

A test that revoking one branch of a capability tree leaves the parent and the sibling branch alive.

## Tier 2: Silicon Reality

A five-slot table with a root, a doomed branch (two capabilities), and a survivor sibling; the cascade of the doomed branch must return exactly 2, close the branch root, and leave root and survivor resolving with the counter at 2; this pins the cascade's scope against over-revocation, which would silently strip authority the caller did not surrender (standards 66.1).

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: the doomed root must classify as SlotEmpty; the survivors' lookups must succeed; any other outcome fails the test.
