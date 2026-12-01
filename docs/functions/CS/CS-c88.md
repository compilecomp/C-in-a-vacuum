# civ-exn test_fault_context_fail_closed

Function ID: CS-c88 (domain CS)

## Tier 1: Beginner

The context validation matrix: constructing a context from any vector at
or above 32 (including u8::MAX) refuses with VectorOutOfRange; attaching
decoded page-fault information succeeds only on the page-fault vector and
refuses with InvalidContext on the general-protection vector; the
accessors round-trip the vector and the attached record; and the six
ExnError display strings are pinned verbatim.

## Tier 2: Silicon Reality

The context is the policy's only input, so its two fail-closed arms are
the boundary between untrusted hardware state and trusted model state: no
out-of-range vector and no contradictory page-fault context can reach
decide. The display strings are pinned in the same test because the
refusals are what the strings name; a drifted message is a diagnostics
regression (standards Law 8). The strings are fixed constants rendered
through core::fmt with no allocation, which is what makes them usable on
the panic path where the heap is unavailable. This test complements Kani
harness CS-b39, which proves the construction refusal over the full u8
range symbolically.

## Silent Failure Checklist

1. Fallbacks: none; both refusal arms and both success arms are asserted.
2. Truncation: none; the vector is stored whole.
3. Wrapping: none; comparisons only.
4. Error codes: VectorOutOfRange for the two out-of-range constructions; InvalidContext for the contradictory attachment; all six display strings pinned.
