---
name: appsec-research
description: Multi-agent application security research harness. Use for full source-code security engagements, taint mapping, vulnerability hunting, precision triage, PoC validation, and advisory writing.
license: MIT
compatibility: opencode
metadata:
  audience: security-researchers
  workflow: application-security-research
  agent-count: "17"
---

# Appsec Research

Use `appsec-research-orchestrator` for a full engagement. Provide `repo` and `name`; optionally provide `stack`, `docker`, `scope`, and `commit`. Results are written under `TARGET-{name}/`.

```text
@appsec-research-orchestrator New engagement: target Gogs. Repo: https://github.com/gogs/gogs.git
```

The orchestrator owns phase order, gates, recall mode, candidate format, and artifact routing. Specialist prompts already contain their class methodology; do not paste this skill body or full prior artifacts into Task messages.

Core pipeline: **find entry points -> source/sink and authority mapping -> find and exploit issues**. Environment, first-party repository checks, triage, composition, experiments, and reporting support those three stages; do not introduce additional agents or a parallel architecture.

Scope excludes standalone third-party package analysis: no SBOM generation, dependency-tree audits, dependency CVE scans, or package risk scoring. Keep stack/runtime identification, dependency installation needed to run the target, target-project prior art, committed-secret/first-party CI checks, and external integration trust boundaries. Inspect library behavior only when necessary to establish an application's actual path, guard guarantee, or exploit prerequisite, not as an independent package audit. Do not require or regenerate old package-audit artifacts or delete existing engagement output.

Cost controls are mandatory:

- Use the five consolidated hunters: execution, access control, data boundary, state integrity, and trust/crypto. Dispatch relevant high-impact paths and selected evidence-backed unresolved capability/invariant questions; the initial taint map is not a discovery ceiling.
- Pass 1 preserves familiar vulnerability checks. Reserve pass 2 for product-specific invariants and implementation comparisons, even after an empty pass 1. Pass 3 requires a selected unanswered question or uncovered material boundary within budget. After pass 3, pass 4 performs adversarial residual review only with a distinct untested angle on a remaining material question or contradictory experiment evidence and remaining budget. Cap recall at four passes; fresh contexts alone do not guarantee independence or coverage.
- Use the orchestrator's bounded PRIMITIVE/HYPOTHESIS ledger (default 10 active records per hunter) and discovery-experiment budget (default 3 per relevant hunter), with explicit owners, missing proof, next actions, and deferred work. These are engagement-wide per-hunter allocations, not reset for each pass; adding pass 4 does not increase them. Do not cap ordinary candidates with the primitive budget or retain generic hardening.
- Pass compact file paths, candidate IDs, and per-hunter steering rows. Keep raw scanner output and unrelated artifacts off-context.
- Link coverage statuses to stable `EV-*` records in the engagement evidence ledger. The orchestrator reconciles source traces, decisions, and existing test evidence; missing evidence stays visible.
- For defensive review quality, compare recon to independent HTTP and non-HTTP entry-point evidence across stacks, validate property-level coverage with `review-quality.py`, and send sampled dismissals for independent human review. See `~/.config/opencode/appsec-research-agents/scripts/REVIEW-QUALITY.md`.
- Skip downstream agents when their documented input gate is empty.
- Do not publish standalone Medium/Low/Informational findings. Retain useful primitives before a full chain is known; review capability/prerequisite composition before final severity filtering. Missing proof stays unresolved, not verified or refuted.
- Use bounded controlled runtime experiments during discovery as well as finding validation. Record blocked environments explicitly. Practical races can be validated with measured repeated trials and controls; determinism and validation are separate properties.
- Treat sink/class matches as suggested clusters, not root-cause duplicate verdicts. Cluster novelty is diagnostic only; stop using strategies attempted, remaining boundaries/questions, experimental yield, and budget rather than a hard 20% rule.
- Final detailed advisories require runtime-validated High/Critical impact. Keep source-only, unresolved, blocked, and deferred claims in aggregate coverage limitations. An empty confirmed set is valid and does not prove untested paths safe.

Individual agents remain available as `appsec-research-<agent-id>` for targeted work.

For offline evaluation of independently adjudicated review results, see
`~/.config/opencode/appsec-research-agents/benchmark/README.md`.
