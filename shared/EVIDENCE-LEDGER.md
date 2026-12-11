# Coverage evidence ledger

`TARGET-{name}/coverage-log.md` is the summary by entry point.
`TARGET-{name}/coverage-claims.json` is the current view by entry point, path
variant, and security property. Give each variant and property a stable ID;
one covered path never upgrades a sibling. The orchestrator owns both views.
`TARGET-{name}/findings/evidence-ledger.md` is the append-only history behind that
view. Original traces, review decisions, and test records stay in their existing
files. The ledger links to them rather than copying their contents.

## Stable links

- In `recon/summary.md`, give each entry-point table row an explicit anchor:
  `<a id="ep-001"></a>EP-001`. Use the lowercase spelling of the existing ID as
  the anchor. Add anchors when adding entries and never change an existing ID.
- In `taint-paths.md` and the appropriate decision or test artifact, use the
  same convention for path, candidate, finding, and test IDs. A table cell or
  heading can hold the anchor. Use a distinct test observation ID for each
  recorded outcome, including a blocked outcome. Link to the exact section or
  row when available; otherwise link to the existing file and name the exact
  row or lines. Never invent an anchor for an older artifact.
- Ledger IDs are engagement-local monotonic `EV-0001`, `EV-0002`, etc., with
  lowercase anchors of their own. Use relative Markdown links. From
  `coverage-log.md`, link evidence IDs as `[EV-0001](findings/evidence-ledger.md#ev-0001)`.
  Multiple records can support one entry point; link the current supporting
  IDs for each changed status, rather than assuming the latest ID covers all
  properties. Earlier decisions remain available in the ledger.

## Ledger entries

The orchestrator initializes the file with a heading and a `Revision: REVISION`
line (outside the entries) using the same identifier as `coverage-claims.json`.
It is the sole ledger writer. Agents return evidence descriptors with
their normal outputs; the orchestrator checks referenced artifacts exist and
appends entries after the phase or completed wave. Keep separate entries for
distinct properties or outcomes. If the same descriptor is delivered again,
reuse its existing ID. New evidence after a correction or retest gets a new ID
and a link to the entry it supersedes.

```markdown
<a id="ev-0001"></a>
## EV-0001 — Export ownership review

- Entry point: [EP-001](../recon/summary.md#ep-001)
- Variant: interactive-export
- Property ID: organization-scope
- Property: Export lookup is scoped to the requesting organization.
- Revision: fixture-revision
- Provenance: source review, access reviewer
- Source status: SOURCE_REVIEWED
- Source: [P-EXPORT-01](../taint-paths.md#p-export-01); `exports.go:42–71`
- Previous evidence: none
```

Only include status fields (`Source status`, `Runtime status`, `Resolution`)
for the outcomes this entry supports. Source evidence for `PARTIAL` and
`SOURCE_REVIEWED` must link to an anchored trace in `taint-paths.md`. A
non-initial `Resolution` requires an anchored `Decision` in `findings/`.
An existing `Test` artifact under `pocs/` must be anchored to support
`RUNTIME_TESTED`, with short `Conditions`, `Control`, and `Result` fields.
For `BLOCKED`, `Test` may link to an anchored blocker in `recon/environment.md`;
record a `Result` explaining what is missing. Use local Markdown links with
percent-encoded spaces and explicit lowercase anchors outside code fences.
Use `Previous evidence: [EV-0001](#ev-0001)` only when replacing an outcome for
the same property, and update the current evidence reference for each
superseded status; the other statuses retain their own support.

```json
{
  "revision": "fixture-revision",
  "claims": [{
    "entry_point": "EP-001",
    "variant": "interactive-export",
    "property": "organization-scope",
    "source": "SOURCE_REVIEWED",
    "runtime": "NOT_TESTED",
    "resolution": "OPEN",
    "evidence": {"source": "EV-0001"}
  }]
}
```

Use `UNTRACED`, `NOT_TESTED`, and `OPEN` when there is no evidence yet; those
initial statuses do not require an evidence reference. Keep partial and
unresolved variants separate. Do not promote an entry-point summary to
fully reviewed when known properties are unreviewed or missing from the
manifest. The checker validates references and status support, not the
truth, relevance, or exhaustiveness of a trace.

Store links and short redacted summaries, never session tokens, raw traffic, or
secrets. Keep local evidence and public advisory content separate. For older
engagements without structured records, run checks only after adding fields
and links from existing evidence; do not infer history or change a status
merely because a file exists.
