# Offline source-review benchmark

`score.py` compares saved, independently adjudicated source-review results. It
does not launch agents, run target code, or read test payloads or traffic.

```sh
python3 score.py example.json
```

The example uses fabricated labels and observations to exercise the scorer.
It is not a measured comparison.

The [critical CVE survey](critical-cve-survey-2025-08-to-2026-11.md) gives the
historical population, its limitations, and the cohorts to use for evaluation.

## Collect comparable results

1. Pick paired pre-fix and fixed revisions, including familiar defects and
   product-specific invariants. Use immutable, private case IDs and revisions;
   keep labels, patch notes, and the companion revision out of the reviewer's
   inputs. Use the same source-only scope and input preparation in both arms.
2. Compare a three-pass cap with a four-pass cap using the same model, scope,
   and total token ceiling. Keep the method otherwise constant and repeat each
   case with clean context. Record actual usage and wall time; include all
   review work in token totals. Preserve failed or incomplete runs separately
   and do not present them as completed zero-finding reviews.
3. Have an independent reviewer judge each arm's saved submitted claims,
   preferably blind to the arm. Map claims to canonical root causes and attach
   a source or evidence-ledger reference. Merge duplicate reports for the same
   root before scoring; preserve all contributing recall passes. Evaluate
   source evidence only. Do not mark unfamiliar claims supported just because
   they do not match the answer key.
4. Diagnose each known miss after scoring and before changing prompts. Use the
   first stage that failed, with an evidence-ledger or source review reference.
   If the artifacts do not let you identify the stage, leave it unclassified.

## Input and metrics

- `protocol`: shared model, scope, and per-run `token_budget`.
- `cases`: case ID → revision, known root causes labeled `familiar` or
  `product_specific`, and `fixed` root IDs. Label a fixed root only if it has a
  known counterpart in the suite. A fixed revision may still have other bugs.
- `arms`: name, harness version, pass cap, and one saved run for each
  case/trial pair. `tokens_by_stage` uses keys `"1"`–`"4"` only for executed
  passes and `"other"` for all remaining work. Record `wall_seconds` and
  `findings` (an empty list means a completed review submitted no claims).
- A finding has a canonical `root_cause`, a `verdict` (`supported`, `refuted`,
  or `unresolved`), an `evidence` reference for that judgment, and `passes`
  listing the recall passes that independently identified that root cause.
  Use `[]` for unattributed work or discovery outside recall. The scorer
  checks attribution against recorded stages but does not verify the evidence.
- Optional `misses` maps each missed known root to `{"stage": "...", "evidence":
  "..."}`. Stages: `inventory` (entry point absent), `mapping` (trace or contract
  missed), `review` (recorded information wasn't investigated), `triage`
  (record supported the claim but the decision rejected it), `insufficient_evidence`
  (the review could not substantiate it). Unannotated misses are `unclassified`.

Results include recall by category, misses by case/trial and stage, supported roots
outside the answer key, refuted claims on fixed revisions, unresolved claims,
and token and wall-clock cost. Totals count root causes per case/trial, so a
recurring root across repeats is counted once per repeat. Per-pass `first`
means earliest recorded attribution and `exclusive` means only one pass
identified that root within that arm. Compare the matched arms to estimate the
fourth pass's added value; attribution alone does not demonstrate causality.
Supported roots outside the answer key are not automatically novel or
previously undisclosed.
