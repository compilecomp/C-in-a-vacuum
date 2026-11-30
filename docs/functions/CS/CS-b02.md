# cep_lint run_docs_tree_rules

Function ID: CS-b02 (domain CS)

## Tier 1: Beginner

Runs the Rosetta documentation rules (tier headings and the Silent Failure Checklist) over every Markdown file under the configured docs tree once per scan. The docs tree is not part of the first-party source targets, so this pass collects it separately.

## Tier 2: Silicon Reality

One sorted tree walk collecting `*.md` files under the `docs_prefix` from the DOC-FILE rule options, one lex per file, and one dispatch of each configured `rosetta_policy` rule in tiers or inquisition mode per file. Cost is O(docs-tree files * lines * rules); an unreadable tree or file yields a severity-1 bootstrap finding and the scan continues, never aborts. Path scoping uses the same prefix predicate as the per-file dispatch so mirrored fixture trees under `tools/cep_lint/tests` exercise the identical primitive. Before this function existed the two rules never ran on real scans, which was a recorded engine defect; both rules now gate every commit through every scan invocation.

## Silent Failure Checklist

1. Fallbacks: an unreadable docs-tree root or file produces a severity-1 CEP-LINT-BOOT finding instead of a silent skip; the remaining files are still scanned.
2. Truncation: none; every collected file is lexed and dispatched.
3. Wrapping: none; file iteration is bounded by the sorted tree contents.
4. Error codes: CEP-LINT-BOOT with the failing path; rule findings carry the configured rule name, severity, file, and line.
