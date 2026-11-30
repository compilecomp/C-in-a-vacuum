# test_create_returns_ready_pid

Function ID: CS-c22 (domain CS)

## Tier 1: Beginner

A test that creation yields a Ready process with the exact credentials, and a zero handle salt is rejected.

## Tier 2: Silicon Reality

Content-checking creation plus the zero-salt rejection that pins the isolation precondition (a zero salt would make export the identity).

## Silent Failure Checklist

1. Fallbacks: none.
2. Truncation: none.
3. Wrapping: none.
4. Error codes: InvalidArgument for the zero salt; anything else fails the test.
