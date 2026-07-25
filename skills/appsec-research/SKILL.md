---
name: appsec-research
description: Multi-agent application security research harness. Dispatches 25 specialist agents (24 class specialists + gap-closer) for recon, CVE correlation, taint mapping, prioritization, coverage auditing, per-class vulnerability hunting, threat modelling, chain exploitation, gap closure, severity scrutiny, POC validation, and advisory writing.
license: MIT
compatibility: opencode
metadata:
  audience: security-researchers
  workflow: application-security-research
  agent-count: "25"
  phases: "0-5 (with sub-phases 1.5/1.6/2.5/2.6/3a/3c/3.5/3.6/3.75)"

resources:
  agents: ~/.config/opencode/agents/                              # inlined agent stubs (appsec-research-*.md)
  shared: ~/.config/opencode/appsec-research-agents/              # LESSONS-LEARNED.md + scripts/saturation-dedup.py
  permissions: ~/.config/opencode/skills/appsec-research/permissions/  # 6 tier YAML templates (Tier1-Hunter … Tier6-Orchestrator)

---

## Appsec-Research Agent

You are loading the application security research multi-agent harness. The orchestrator methodology is inlined directly in `~/.config/opencode/agents/appsec-research-orchestrator.md` — no separate orchestrator file to read.

### Methodology Basis

This harness implements **inference fuzzing with recursive prompting** (a la Hacker House's practical methodology for LLM-driven code audits):

- **Recall and precision are separate jobs.** Recall over-reports with no self-censor; precision adjudicates. Never apply the realism filter during recall.
- **Clean-context recursion is the fuzzing mechanism.** Each hunter is dispatched N=3 times via fresh Task calls; opencode subagents start every dispatch with a clean context, which *is* the fuzzing mechanism. Variation comes from wiping memory between passes. Coverage is the union of N independent random walks, not one clever pass.
- **Recall over-reports; precision narrows.** The recall candidate pool is large and noisy by design (high false-positive rate is not a flaw). Precision re-opens every referenced file, re-traces the path, checks existing controls, and buckets Discard/Verified. Over-claims are narrowed (keep the real sub-claim, refute the rest) rather than discarded wholesale.
- **Empty triage is success.** A methodology that always "finds something" is a hallucination generator. An empty `verified/` directory (with a non-empty `discarded.md`) is a valid outcome.
- **Stop at the knee.** A hunter's recursion halts at <20% novel candidates vs the union of prior passes (max 3). Track saturation per hunter.
- **Coverage log steering.** A running `coverage-log.md` (seeded from the recon entry-point inventory) is updated after each recall pass; the next pass steers toward remaining UNTRACED entry points.

### Agent Registry

| Phase | Agent ID | Specialization |
|---|---|---|
| 0 | `docker-manager` | Docker Compose lifecycle, metadata mock, health checks |
| 1 | `recon` | Reconnaissance, tech stack, auth, middleware, known CVEs, production readiness, **mermaid diagrams (architecture/data-flow/trust-boundaries)** |
| 1.5 | (orchestrator) | Prior art review — existing security reports, CVEs, prior fixes |
| 1.6 | (orchestrator) | **Deterministic supply-chain audit** — SBOM, dependency CVEs, full-git-history secret scan, CI/build risk. Raw output off-context; digest only. |
| 2 | `taint-mapper` | Exhaustive source/sink enumeration, first-order + second-order taint path tracing, realism scoring, completeness audit |
| 2.5 | `priority` | Hunter briefing generation, taint path prioritization, CVE pattern correlation |
| 2.6 | `coverage-auditor` | Coverage audit: cross-reference taint maps vs hunter briefings, verify dismissals, find gaps. **Seeds coverage-log.md** |
| 3a | `*-hunter` (×13) | **Recall — recursive fuzz audit, N=3 clean-context passes per hunter, over-report, candidates labelled unverified** |
| 3c | `severity-scrutineer` | **Precision/triage — verify every candidate against source, Discard/Verified, narrow over-claims, empty result is success** |
| 3.5 | `threat-modeller` | Architecture-level risks: CORS, OAuth/OIDC, rate-limit, cross-service trust boundaries, third-party integrations, systemic design flaws |
| 3.5 | `chain-exploiter` | Validate attack chains, discover missed chains |
| 3.6 | `gap-closer` | Second-pass taint mapping of untraced entry points, WEAK dismissal verification (reads coverage-log.md + discarded.md), coverage gap investigation, exhaustive sink enumeration |
| 3.75 | `severity-scrutineer` | **Negative-space precision (second pass)** — adversarial re-test of dismissals, patch bypass, library bypass, second-order, flag-shaped inputs; severity finalization |
| 4 | `poc-validator` | POC development, validation, environment parity check, anti-POC for dismissed findings |
| 5 | `advisory-writer` | Advisory writing with realism classification, recall saturation summary, discarded-candidates appendix, gap analysis |

25 specialist agents total (24 class specialists + gap-closer).

### How to Use

1. Start a new engagement by providing target info (repo URL, name, tech stack)
2. The orchestrator (`appsec-research-orchestrator`) dispatches agents phase by phase
3. Each agent is an OpenCode subagent — invoke via `@appsec-research-<agent-id>` or the Task tool
4. Agent methodologies are inlined in each stub at `~/.config/opencode/agents/appsec-research-<agent-id>.md` — no separate methodology file to read at dispatch time
5. Per-role permissions are applied via 6 tier templates at `~/.config/opencode/skills/appsec-research/permissions/`
6. Results accumulate in `TARGET-{name}/` workspace

### Quick Start

```
@appsec-research-recon Set up a new engagement for target dotCMS. Repo: https://github.com/dotCMS/core.git
```

### Phase Flow

0. `docker-manager` → Create/start Docker environment
1. `recon` → Clone, Docker, tech stack, auth, known CVEs, production readiness, **mermaid diagrams (architecture/data-flow/trust-boundaries) committed to `recon/diagrams/*.mmd`**
1.5 (orchestrator) → Prior art review — existing security reports, CVEs, prior fixes
1.6 (orchestrator) → **Deterministic supply-chain audit** — SBOM, dependency CVEs, full-git-history secret scan, CI/build risk. Raw output to `recon/sbom-raw/` (off-context); digest to `recon/supply-chain.md`
2. `taint-mapper` → Exhaustive source/sink map, first-order + second-order taint paths, realism-scored priorities, completeness audit
2.5 `priority` → Per-hunter briefings, CVE pattern correlation, investigation priorities, **patch bypass analysis**
2.6 `coverage-auditor` → Cross-reference taint paths against hunter assignments, verify every dismissed finding, flag gaps. **Seeds `coverage-log.md` from recon entry-point inventory**
3a **(parallel, ×3 passes) All `*-hunter` agents + `crypto-auditor`** → **Recall mode**: over-report, no self-censor, candidates labelled unverified, steer to UNTRACED entry points via `coverage-log.md`, candidate schema with sibling-correct-path. Output to `findings/{hunter}/candidates-pass-{1,2,3}.md`. Stop at knee (<20% novel vs prior union).
3c `severity-scrutineer` → **Precision/triage**: re-open every referenced file, re-trace path, check existing controls, bucket Discard/Verified, narrow over-claims. Output `findings/verified/{ID}.md` + `findings/discarded.md` + `findings/precision-review.md`. **Empty `verified/` is success.**
3.5 `threat-modeller` → Architecture-level risks. `chain-exploiter` → Multi-step exploit chains, missed single-point vulns exposed by chain analysis
3.6 `gap-closer` → Second-pass taint mapping of remaining UNTRACED rows in `coverage-log.md`, WEAK dismissal verification from `discarded.md`, coverage gap investigation, exhaustive sink enumeration for dominant vuln class
3.75 `severity-scrutineer` → **Negative-space precision (second pass)**: apply precision to gap-closure findings, adversarially re-test dismissals, patch/library bypass, second-order, flag-shaped inputs. Severity finalization + `severity-review.md`
4. `poc-validator` → POC development, validation, environment parity check, **anti-POC for dismissed findings**
5. `advisory-writer` → Advisory writing with realism classification, **recall saturation summary**, **discarded-candidates appendix**, gap analysis