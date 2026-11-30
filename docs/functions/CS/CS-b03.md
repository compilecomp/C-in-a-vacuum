# cep_lint run_doc_sync

Function ID: CS-b03 (domain CS)

## Tier 1: Beginner

Runs only the DOC-SYNC check: the lint configuration and the standards document must agree in both directions and their versions must match. Used by CI as the dedicated DOC-SYNC gate.

## Tier 2: Silicon Reality

Loads the configuration through the workspace path resolver (so the gate behaves identically from the repository root and from a package root), runs the DOC-SYNC primitive once over the standards document, prints the findings in the deterministic report order, and maps the outcome to the CLI exit-code contract: 0 clean, 1 drift findings at fail_on severities, 2 bootstrap failure. Before this mode existed, the CI gate scanned the lint configuration file itself as a source target, which judged a JSON document with source rules and exited 1 on main (ticket CEP-15); the dedicated mode checks exactly what the gate name claims.

## Silent Failure Checklist

1. Fallbacks: none; the gate either runs the check or exits 2 with a bootstrap diagnostic.
2. Truncation: none; every documented rule and every configured rule is compared.
3. Wrapping: none; the check is one pass over the document.
4. Error codes: exit 2 unreadable or invalid configuration; exit 1 with one finding per drift direction plus the version comparison; exit 0 on a synced repository.
