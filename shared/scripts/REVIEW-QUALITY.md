# Defensive source-review quality checks

These tools read saved review artifacts. They do not start the
application, send requests, or run agents. Keep the outputs for the source
reviewer; differences are coverage questions, not findings or dispatch orders.

## Independent entry-point inventory comparison

Use the same JSON format for every language and framework, and for HTTP and
non-HTTP entry points. Compare recon against independent evidence such as a
saved route export, API or RPC schema, queue subscription manifest, scheduler
configuration, CLI command registry, or a separate source review. One
independent inventory can combine several artifacts. Prepare recon before
looking at the independent inventory. Copying recon into a second file does
not provide an independent check.

```sh
python3 review-quality.py compare-entrypoints /path/to/TARGET-name/recon/entrypoints-independent.json /path/to/TARGET-name/recon/entrypoints-recon.json
```

Both inputs need the same pinned `revision`, a `basis` describing their
provenance and collection scope, an `entries` array, and an `unresolved`
array. Each entry has a matching identity `(kind, scope, trigger, variant)`,
where `variant` can be omitted when the other three fields are unique. Use
distinct variants for registrations with the same trigger if they represent
different dispatch paths. Choose consistent names for the comparison; beyond
outer whitespace, the tool does not infer equivalence, translate framework
wildcards, or resolve mount prefixes. `kind` is open-ended: examples
include `http`, `rpc`, `graphql`, `webhook`, `websocket`, `queue`,
`schedule`, `cli`, `plugin`, and `stored-input`. `scope` identifies the
service, listener, worker group, or other execution surface. Every entry
needs a source or artifact `evidence` reference. Recon entries additionally
need their `entry_point` IDs; independent rows do not.

```json
{
  "revision": "REVISION",
  "basis": "Saved public API specification and worker deployment manifest",
  "entries": [
    {"kind": "http", "scope": "public-api", "trigger": "GET /status", "evidence": "openapi.yaml:22"},
    {"kind": "queue", "scope": "export-worker", "trigger": "exports.requested", "evidence": "deploy/worker.yaml:37"}
  ],
  "unresolved": [
    {"kind": "schedule", "scope": "maintenance", "evidence": "deploy/jobs.yaml:52", "reason": "Cron trigger supplied at deployment"}
  ]
}
```

Use `unresolved` for entries that cannot be named or matched reliably (for
example, a deployment-driven trigger or a generated registration). Record
`scope`, `evidence`, and `reason`; `kind` is optional for those rows.
Save the comparison to `recon/entrypoints-comparison.json`. It reports matches
with both evidence references, independent entries absent from recon,
recon-only entries, and unresolved items from each input. Reconcile gaps with
a human reviewer. A partial schema or export may legitimately omit recon-only
entries, and two inventories can miss the same entry point. A match is not
proof that an entry point is reachable, deployed, secure, or fully reviewed.
If there is no second source, record that the comparison is unavailable.

## Property evidence

Use the [ledger contract](../EVIDENCE-LEDGER.md) for `coverage-claims.json` and
anchored evidence. Check the property claims after changing them and before
reporting review coverage:

```sh
python3 review-quality.py check-coverage /path/to/TARGET-name
```

Exit status 0 means the supplied records pass structural checks; 1 means
reported evidence errors, and 2 means the input could not be read or parsed.
Unrecorded properties remain unmeasured, even when every supplied record
passes. Do not read credentials or copy raw traffic into these files.

## Blind review of sampled dismissals

Freeze a private `findings/dismissal-sample-input.json` with `revision` and
`dismissals`. Each dismissal has `id`, `entry_point`, `variant`, `property`,
`disposition` (`SAFE`, `DUPLICATE`, `BELOW_SCOPE`), `question`, and `source`.
For duplicates also provide a neutral `comparison` source reference. Write
questions and references without verdicts, IDs that reveal outcomes, prior
triage arguments, or links to the earlier decision. Record the seed and cap
before inspecting the sample. The default samples up to three items per
disposition; sampling is reproducible and does not depend on input order.

```sh
python3 review-quality.py sample-dismissals findings/dismissal-sample-input.json --seed REVIEW-SEED > blind-review.json
python3 review-quality.py compare-dismissals findings/dismissal-sample-input.json reviewer-answers.json --seed REVIEW-SEED
```

Share only the blind packet and relevant source with an independent reviewer.
Answers copy the packet's `sample_id` to prevent a reply from being associated
with a changed sample. Use `{"revision": "REVISION", "sample_id": "HASH", "reviews": [{"review_id": "R001",
"verdict": "SUPPORTED_DEFECT", "evidence": "policy.go:35–52"}]}`. Verdicts
also allow `SAFE`, `DUPLICATE`, `BELOW_SCOPE`, and `UNRESOLVED`. Use the same
frozen inputs, cap, and seed for comparison. Partial review stays `pending`.
Reconcile disagreements and independently supported defects with the human
reviewer; the tool does not change verdicts. Because categories are sampled
separately, the raw disagreement count is not an overall false-negative rate.

For completed matched reviews, the [benchmark scorer](../benchmark/README.md)
can tabulate known misses by stage while preserving equal-budget comparisons.
