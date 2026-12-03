# test_frontend_aggregate_stats

Function ID: MEM-c37 (domain MEM)

## Tier 1: Beginner

Adversarial aggregate statistics matrix (ticket CEP-106): class_stats returns each enabled class's live, free, and capacity and the disabled-class zeros, refuses classes at and beyond the count, and stats conserves live plus free equals capacity over every observation; the fragmented-free metric counts only partially occupied classes (one live of two strands one, empty, full, and disabled classes strand nothing), returns to zero at full drain, and rises under a mixed fill.

## Tier 2: Silicon Reality

Host test target; offline; lifecycle-dominant distribution. Cycles are not measured (pending the CIV-4 PMC hardware contract, ticket CEP-91).

## Silent Failure Checklist

1. Fallbacks: none; the aggregates are the counters' exact sums.
2. Truncation: every enabled class is visited.
3. Wrapping: checked accumulations.
4. Error codes: InvalidClass for the class bounds; Overflow is the retained defense.
