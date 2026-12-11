# Recall diagnostics

Run against an engagement's findings directory:

```sh
python3 ~/.config/opencode/appsec-research-agents/scripts/saturation-dedup.py TARGET-example/findings 20
```

The optional percentage flags low **cluster** yield; it does not halt a hunter.
The orchestrator decides using strategies attempted, remaining boundaries,
unresolved questions, experimental results, and budget. Recall remains capped
at four passes. After pass 3, pass 4 is adversarial residual review: investigate
a distinct untested angle on a selected remaining material question or
contradictory experimental evidence, not another free sweep. It uses remaining
engagement-wide per-hunter record/experiment budgets, not a fresh allocation.
A cap/budget stop is not proof of coverage or safety.

## Input contract

Each executed hunter pass writes `findings/{hunter-id}/candidates-pass-{1,2,3,4}.md`, even when
the pass produces zero records. Do not create files for skipped passes. Include strategy, reviewed EP IDs, residual
questions, and blocked/deferred work in that file. Missing files are not empty
passes. The directory identifies the hunter; the filename identifies the pass.

All record kinds share the same heading and have unique IDs:

```markdown
## CANDIDATE-ACCESS-P2-001: Queued export after membership revocation
- Kind: HYPOTHESIS
- Class: Authorization
- Source: api/exports.go:42
- Sink: jobs/exports.go:81
- Capability / Invariant: Revoked members must not receive queued exports
- Potential impact: IMPACT_UNRESOLVED
- Missing evidence / Next test: Queue as member, revoke, execute; compare against an authorized control
```

Kind is CANDIDATE, PRIMITIVE, or HYPOTHESIS; omitted Kind defaults to CANDIDATE
for older artifacts. Missing sink/class evidence is reported and retained
separately, not grouped into one unknown defect. Malformed headings, duplicate
IDs, or filename/pass mismatches are errors rather than silently dropped input.

Sink location and class only suggest clusters. They do **not** establish shared
root cause or authorize discarding records. Novelty is the number of new unique
clusters divided by unique clusters in the current pass, compared with the
union of earlier passes. Pass-4 novelty compares against the union of passes
1–3. Empty and missing pass-4 files remain distinct in the report. It does not
measure previously undisclosed bugs.

## Regression tests

From this directory:

```sh
python3 -B -m unittest discover -s tests -v
```

Tests use temporary synthetic artifacts; they do not run a security engagement.
They verify parsing, empty/missing passes, record retention, cluster arithmetic,
diagnostic-only stopping guidance, CLI errors, and key cross-agent prompt
contracts. They do not establish that
the revised prompts increase real-world vulnerability yield; compare repeated
engagements at equal budgets to measure that.
