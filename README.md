# appsec-research-harness

A multi-agent application security research harness for [opencode](https://opencode.ai). Dispatches **25 specialist agents** (24 class specialists + gap-closer) across phases 0-5 to perform thorough security research of web applications, APIs, and infrastructure services.

The harness implements **inference fuzzing with recursive prompting**: recall and precision are split across two modes, recall runs as N=3 clean-context random walks over the threat-modeled attack surface, and precision adjudicates the noisy candidate pool. opencode subagents start every Task dispatch with a fresh context — this *is* the fuzzing mechanism. Variation comes from wiping memory between passes, not from cleverness of any one pass. Coverage is the union of N independent walks.

## What it does

The harness automates the full vulnerability research lifecycle:

1. **Phase 0 — Environment Setup**: Docker Compose lifecycle, health checks, test account seeding
2. **Phase 1 — Reconnaissance**: Tech stack, entry points, auth mechanisms, security middleware, known CVEs, mermaid diagrams (architecture / data-flow / trust-boundaries)
3. **Phase 1.5 — Prior Art Review**: Existing audit reports, prior fixes, scope gaps
4. **Phase 1.6 — Deterministic Supply-Chain Audit**: SBOM, dependency CVEs, full-git-history secret scan, CI/build risk (raw output off-context; digest only)
5. **Phase 2 — Taint Mapping**: Exhaustive source/sink enumeration, first-order + second-order taint path tracing with full propagation, realism scoring, security library bypass mapping
6. **Phase 2.5 — Priority Briefing**: Per-hunter briefings, CVE pattern correlation, patch-bypass analysis
7. **Phase 2.6 — Coverage Audit**: Cross-reference taint maps against hunter assignments, verify every dismissal, seed `coverage-log.md` for recall steering
8. **Phase 3a — Recall (recursive, N=3 clean-context passes per hunter)**: 13 class-specific hunters + crypto-auditor over-report with no self-censor; candidates labelled unverified; saturation knee at <20% novel
9. **Phase 3c — Precision/Triage**: severity-scrutineer verifies every candidate against source, buckets Discard/Verified, narrows over-claims; empty `verified/` is success
10. **Phase 3.5 — Threat Modelling + Chain Exploitation**: Architecture-level risks (CORS, OAuth, rate-limit) + multi-step exploit chains
11. **Phase 3.6 — Gap Closure**: Second-pass taint mapping of untraced entry points, WEAK dismissal verification, exhaustive sink enumeration
12. **Phase 3.75 — Negative-Space Precision (second pass)**: Adversarial re-test of dismissals, patch/library bypass, second-order, flag-shaped inputs; severity finalization
13. **Phase 4 — PoC Validation**: Python POCs, mandatory POC-per-Critical, anti-POCs for dismissed findings, environment parity checks
14. **Phase 5 — Advisory Writing**: Consolidated report with remediation guidance, recall saturation summary, discarded-candidates appendix, gap analysis, realism classification

## Agent Registry (25 agents)

| Phase | Agent | Specialization | Permission Tier |
|---|---|---|---|
| 0 | `docker-manager` | Docker Compose lifecycle, health checks, test account seeding | 5 — Docker/env manager |
| 1 | `recon` | Reconnaissance, tech stack, auth, middleware, known CVEs, mermaid diagrams | 4 — Recon |
| 1.5 | (orchestrator) | Prior art review — existing reports, CVEs, prior fixes | 6 — Orchestrator |
| 1.6 | (orchestrator) | Deterministic supply-chain audit — SBOM, dep CVEs, secret scan, CI risk | 6 — Orchestrator |
| 2 | `taint-mapper` | Source/sink enumeration, first-order + second-order taint tracing, realism scoring | 2 — Analyst |
| 2.5 | `priority` | Hunter briefings, CVE correlation, patch-bypass analysis | 2 — Analyst |
| 2.6 | `coverage-auditor` | Coverage gate: taint maps vs hunter assignments, seeds `coverage-log.md` | 2 — Analyst |
| 3a | `sqli-hunter` | SQL injection (all variants, 16 ORMs, HQL, DQL, stored procedures) | 1 — Hunter |
| 3a | `rce-hunter` | RCE, argument injection, flag-shaped input, security-library bypass | 1 — Hunter |
| 3a | `auth-bypass-hunter` | Auth bypass, IDOR, SAML, OIDC, WebAuthn, privilege escalation | 1 — Hunter |
| 3a | `ssrf-hunter` | SSRF, cloud metadata (IMDSv1/v2), gRPC reflection, Kubernetes API | 1 — Hunter |
| 3a | `lfi-hunter` | LFI, path traversal, PHP wrapper chains, `php://filter`, `zip://` | 1 — Hunter |
| 3a | `ssti-hunter` | SSTI across 16 template engines | 1 — Hunter |
| 3a | `file-upload-hunter` | Unsafe uploads, polyglots, Zip Slip, extension bypass | 1 — Hunter |
| 3a | `xss-csrf-hunter` | XSS, CSRF, DOM Clobbering, XS-Leaks, cache poisoning | 1 — Hunter |
| 3a | `xxe-hunter` | XXE, XInclude, SVG, SAML, per-language parser config | 1 — Hunter |
| 3a | `business-logic-hunter` | Price manipulation, workflow bypass, GraphQL depth, feature flags | 1 — Hunter |
| 3a | `race-condition-hunter` | TOCTOU, DB races, advisory locks, Kafka/SQS, HTTP/2 single-packet | 1 — Hunter |
| 3a | `deserialization-hunter` | Java/Python/PHP/Go/Node/.NET/Swift/C++ gadget chains | 1 — Hunter |
| 3a | `crypto-auditor` | JWT (jku/x5u/kid injection), CBC padding oracle, ECB replay, Bleichenbacher | 1 — Hunter |
| 3c | `severity-scrutineer` | Precision triage + negative-space review (dual-mode) | 2 — Analyst |
| 3.5 | `threat-modeller` | CORS, OAuth/OIDC, rate-limit, cross-service trust boundaries | 2 — Analyst |
| 3.5 | `chain-exploiter` | Multi-step exploit chains, mandatory finding-pair enumeration | 2 — Analyst |
| 3.6 | `gap-closer` | Second-pass taint mapping, WEAK dismissal verification, exhaustive sink enumeration | 2 — Analyst |
| 3.75 | `severity-scrutineer` | (secondary role) Negative-space precision, severity finalization | 2 — Analyst |
| 4 | `poc-validator` | POC development, mandatory POC-per-Critical, anti-POCs, env parity | 3 — PoC validator |
| 5 | `advisory-writer` | Consolidated advisory, recall saturation summary, discarded-candidates appendix | 2 — Analyst |

## Permission tiers

Per-role least-privilege. Six templates at `skills/appsec-research/permissions/`:

| Tier | Scope | Bash |
|---|---|---|
| **1 — Hunter** (13) | read source, write findings | read-only inspectors + `python3` + `git log/show/diff` |
| **2 — Analyst** (8) | Tier 1 + organize report files | Tier 1 + `cp/mv` |
| **3 — PoC validator** (1) | Tier 2 + execute PoCs | Tier 2 + `python` + `curl/wget` + `nc/socat` + `docker exec` |
| **4 — Recon** (1) | Tier 2 + clone + advisory lookup | Tier 2 + `git clone` + `gh` + `curl` + DNS recon |
| **5 — Docker/env manager** (1) | full system | Tier 2 + `docker` + shells + package managers + compilers |
| **6 — Orchestrator** (1) | dispatch + light bash | `ls/cat/mkdir/python3` + `git status/diff` + `task: appsec-research-*` |

Hunters (Tier 1) do **not** have `nmap`, `nc`, `ssh`, `docker`, `curl`, `npm`, `make`, `cargo`, `go`, `java`, etc. — they read source code and write findings. The docker-manager (Tier 5) is the only agent with broad system access.

## Installation

### Prerequisites

- [opencode](https://opencode.ai) installed
- `gh` CLI authenticated (for target repo cloning)
- `python3` (for the saturation helper script)

### Setup

1. Clone this repo:

```bash
git clone https://github.com/GerhardBotha97/appsec-research-harness.git
```

2. Copy the harness into your opencode config:

```bash
# Agent stubs (methodology inlined — no separate methodology/ dir needed)
cp appsec-research-harness/agents/*.md ~/.config/opencode/agents/

# Shared resources (LESSONS-LEARNED.md + saturation helper script)
cp -r appsec-research-harness/shared ~/.config/opencode/appsec-research-agents

# Skill (SKILL.md + 6 permission tier templates)
cp -r appsec-research-harness/skills/appsec-research ~/.config/opencode/skills/
```

3. Add the skill path to your `opencode.jsonc`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "skills": {
    "paths": [
      "~/.config/opencode/skills/appsec-research"
    ]
  }
}
```

4. Restart opencode.

### Alternative: symlink instead of copy

If you prefer to keep the repo as the source of truth and symlink into opencode:

```bash
# Symlink the agent stubs (one per agent — pick the ones you need, or all 25)
for f in appsec-research-harness/agents/*.md; do
  ln -sf "$(pwd)/$f" ~/.config/opencode/agents/"$(basename "$f")"
done

# Symlink the shared resources dir
ln -sf "$(pwd)/appsec-research-harness/shared" ~/.config/opencode/appsec-research-agents

# Symlink the skill
ln -sf "$(pwd)/appsec-research-harness/skills/appsec-research" ~/.config/opencode/skills/appsec-research
```

## Usage

Start an engagement by invoking the orchestrator or recon agent:

```
@appsec-research-orchestrator New engagement: target Gogs. Repo: https://github.com/gogs/gogs.git
```

Or start directly with recon:

```
@appsec-research-recon Set up a new engagement for target Gogs. Repo: https://github.com/gogs/gogs.git
```

The orchestrator will dispatch agents phase by phase. Results accumulate in `TARGET-{name}/` in your working directory.

### Engagement parameters

- **repo** (required): Git repository URL
- **name** (required): Target name
- **stack** (optional): Technology stack (auto-detected if omitted)
- **docker** (optional): Docker Compose file path (enables live POC testing)
- **scope** (optional): Specific files/directories to audit
- **commit** (optional): Git commit hash (defaults to HEAD)

## Repository structure

```
appsec-research-harness/
├── agents/                                # 25 inlined agent stubs (YAML frontmatter + methodology body)
│   ├── appsec-research-advisory-writer.md
│   ├── appsec-research-auth-bypass-hunter.md
│   ├── ...
│   ├── appsec-research-gap-closer.md      # NEW — closes coverage gaps after Phase 3.5
│   ├── appsec-research-orchestrator.md    # mode: primary — full Phase 0-5 methodology inlined
│   └── ... (25 total)
├── shared/                                # Reference assets shared across agents
│   ├── LESSONS-LEARNED.md                 # Historical misses + methodological corrections
│   └── scripts/
│       └── saturation-dedup.py           # Recall saturation helper (Phase 3b stopping criterion)
├── skills/
│   └── appsec-research/
│       ├── SKILL.md                       # Skill registration + agent registry
│       └── permissions/                   # 6 permission tier YAML templates
│           ├── Tier1-Hunter.yaml
│           ├── Tier2-Analyst.yaml
│           ├── Tier3-PoC-Validator.yaml
│           ├── Tier4-Recon.yaml
│           ├── Tier5-Docker-Manager.yaml
│           └── Tier6-Orchestrator.yaml
├── opencode.jsonc                         # Config snippet (add to your opencode.jsonc)
└── README.md
```

**Key design change vs v1**: methodologies are **inlined** into each agent stub (no separate `methodology/<id>/agent.md` files). One file per agent. Methodologies travel with their YAML frontmatter + permission tier. No symlink indirection at dispatch time.

## Key design principles

1. **Evidence over assumption** — Every finding must reference specific code paths (file:line), not vague descriptions
2. **Recall and precision are separate jobs — never apply the realism filter during recall.** Recall over-reports with no self-censor; precision (severity-scrutineer) adjudicates the noisy candidate pool
3. **Coverage comes from many independent clean-context walks, not one clever pass.** A single pass over a large codebase anchors early, runs out of context, and quietly stops looking. N=3 fresh-context passes behave like independent random walks
4. **Empty triage is a valid outcome.** A methodology that always "finds something" is a hallucination generator. An empty `verified/` directory with a non-empty `discarded.md` is success
5. **Composability awareness** — Web applications don't exist in isolation; always consider cross-service interactions, API chains, and third-party integrations
6. **Full path coverage** — Every taint path must be traced through every intermediate variable, transformation, and guard. No source-sink pair may be dismissed without explicit justification
7. **Stop at the knee.** A hunter's recursion halts at <20% novel candidates vs the union of prior passes (max 3). Track saturation per hunter
8. **Coverage-log steering.** A running `coverage-log.md` (seeded from the recon entry-point inventory) is updated after each recall pass; the next pass steers toward remaining UNTRACED entry points
9. **Patch-bypass analysis** — For every known patch/fix, enumerate ALL code paths that reach the same operation type and check whether each goes through the patched code
10. **Anti-POC verification** — Dismissed findings get anti-POCs that would fail if the safety claim is wrong
11. **Sibling-correct-path field** — Every recall candidate names a nearby code path that does the operation safely (or states "no sibling found"). An isolated regression (sibling safe, this path not) is the strongest precision signal

## Lessons learned

A standing record of historical misses, post-mortems, and the methodological corrections derived from them is in `shared/LESSONS-LEARNED.md`. This file is **reference material**, not a dispatched agent. Agent methodologies implement the *actionable* mandatory checks; the lessons-learned file preserves the *incident context and rationale* so that the intent of each check is unambiguous.

Two incidents documented so far:
1. **Gogs RCE-010** — PR rebase `--exec` argument injection bypassing the `git-module` `--end-of-options` library fix (one fix, two paths, one bypassed)
2. **Recall/precision methodological shift** — the move from single-pass hunting with inline realism filtering to inference fuzzing with recursive prompting (Hacker House methodology, July 2026)

## License

MIT
