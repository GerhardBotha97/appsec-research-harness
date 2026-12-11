# appsec-research-harness

A **five-hunter** application security research harness for [opencode](https://opencode.ai), supported by 12 coordination/specialist roles (**17 OpenCode agent roles total**). It reports only runtime-validated High/Critical findings.

> **Quick facts:** 5 hunters | 12 support roles | 17 OpenCode agent files. The hunters do discovery; the support roles coordinate, map, triage, validate, and report.

The harness implements **inference fuzzing with recursive prompting**: recall and precision are split across two modes, relevant hunters run up to four clean-context walks steered by distinct investigation questions, and precision adjudicates the noisy candidate pool. Passes stop on selected-question resolution and budget, not on a fixed novelty percentage, and sink-specific hunters are skipped only after inventory and evidence-backed review confirm their attack surface is empty.

## Architecture

### What the skill sets up

The OpenCode skill defines the scope, roles, and evidence expected at each handoff. The review record pins a source revision so every role can cite the same version of the code. Agent definitions pair role instructions with their OpenCode configuration.

### Which agent does what

The orchestrator reconciles evidence from the specialists and owns the shared ledger. Recon and the Taint Mapper identify entry points and source paths. The Threat Modeller records trust boundaries, the Coverage Auditor tracks gaps, and the Severity Scrutineer records triage decisions. The Advisory Writer turns supported findings and review limitations into a report.

```mermaid
flowchart TD
    accTitle: Six phases of the AppSec Research Harness
    accDescr: Phases zero through two define scope, inventory entry points, and map source paths. Phases three and four record triage decisions and validation observations. Phase five reports supported findings and unresolved coverage limits.

    subgraph PREP[Scope and mapping]
        P0["0 · Environment setup<br/>Scope and source revision"]
        P1["1 · Source inventory<br/>Entry points and assumptions"]
        P2["2 · Data-flow mapping<br/>Source paths and trust boundaries"]
        P0 --> P1 --> P2
    end

    subgraph REVIEW[Review and evidence]
        P3["3 · Specialist review and triage<br/>Evidence references and decisions"]
        P4["4 · Validation evidence<br/>Recorded conditions and outcomes"]
        P3 --> P4
    end

    P2 --> P3
    P4 -->|Supported evidence| P5["5 · Advisory writing<br/>Findings, remediation, and review limits"]
    P4 -.-> G[Unresolved evidence]
    G -.->|Coverage limits| P5

    classDef prep fill:#e8efd9,stroke:#71845e,color:#263728,stroke-width:1.5px;
    classDef review fill:#f5ebd5,stroke:#997749,color:#392b1c,stroke-width:1.5px;
    classDef report fill:#254733,stroke:#254733,color:#ffffff,stroke-width:1.5px;
    classDef open fill:#f7f7ef,stroke:#65756a,color:#344a3d,stroke-dasharray:4 3;
    class P0,P1,P2 prep;
    class P3,P4 review;
    class P5 report;
    class G open;
    style PREP fill:#f5f8ee,stroke:#c5d1b8,color:#263728
    style REVIEW fill:#fbf7ed,stroke:#dbcaac,color:#392b1c
```

### What the five hunters review

Take a synthetic export feature with an HTTP endpoint and a background worker. Each specialist reviews a different property of that feature and returns evidence scoped to the path it reviewed.

| Specialist | Property in the export example |
|---|---|
| Execution | The worker uses a fixed renderer with structured options. |
| Access Control | The server checks organization ownership when a user requests or retrieves an export. |
| Data Boundary | The database receives export filters as bound values. |
| State Integrity | Duplicate completion notifications leave the job in the same state and publish one event. |
| Trust and Crypto | The service verifies signed notifications with the expected key and audience. |

### What the tool profile controls

Each role has a permission profile that governs which tools OpenCode allows, blocks, or sends for approval. The role instructions describe what to review and what evidence to return. The profile sets the access available for that work.

### What a handoff looks like on disk

`coverage-claims.json` records the current status for each entry point, path variant, and security property. In the export example, source evidence for the HTTP ownership check supports that path alone. The worker keeps its own coverage entry. Each status can cite an `EV-*` record in the [evidence ledger](shared/EVIDENCE-LEDGER.md), which links back to the original artifact and records its provenance.

### What the scripts and reviewers check

The [offline review quality checks](shared/scripts/REVIEW-QUALITY.md) compare saved entry point inventories, verify coverage evidence references, and prepare blind samples of dismissed claims for a second reviewer. A checker can confirm that a reference resolves. A reviewer decides whether the cited source supports the claim.

## What it does

The harness automates the full vulnerability research lifecycle:

1. **Phase 0 — Environment Setup**: Docker Compose lifecycle, health checks, test account seeding
2. **Phase 1 — Reconnaissance**: HTTP/non-HTTP entry-point inventory with stable EP IDs, tech stack, auth mechanisms, security middleware, security contracts, known project CVEs, mermaid diagrams (architecture / data-flow / trust-boundaries)
3. **Phase 1.5 — Prior Art Review**: Existing audit reports, prior fixes, scope gaps
4. **Phase 1.6 — Repository Security Inventory**: Committed-secret scan across git history plus first-party CI/build trust-boundary review (raw output off-context; digest only). No dependency or package audit.
5. **Phase 2 — Taint Mapping**: Source/sink inventory, first- and second-order tracing, guard completeness, authority/tenant context, impact scoring (`CRITICAL`, `HIGH`, `IMPACT_UNRESOLVED`, `BELOW_SCOPE`)
6. **Phase 2.5 — Priority Briefing**: Per-hunter briefings, CVE pattern correlation, patch-bypass analysis
7. **Phase 2.6 — Coverage Audit**: Verify ownership of every High/Critical-potential and selected unresolved path, seed `coverage-log.md`, initialize the evidence ledger, and compare independent entry-point inventories
8. **Phase 3a — Recall (up to four gated clean-context passes)**: familiar patterns, product-specific invariants, targeted investigation, then adversarial residual review
9. **Phase 3b — Stopping Review**: `saturation-dedup.py` diagnostics over executed pass files; sink/class clusters are suggestions, not duplicate verdicts
10. **Phase 3c — Precision/Triage**: verify candidates as Discard, Out of Scope, or Verified High/Critical; retain useful primitives and unresolved evidence
11. **Phase 3.5 — Threat Modelling + Chain Exploitation**: Architecture-level risks (CORS, OAuth, rate-limit) and multi-step capability chains
12. **Phase 3.6 — Gap Closure**: Second-pass taint mapping of untraced entry points, WEAK dismissal verification, exhaustive sink/decision enumeration
13. **Phase 3.75 — Negative-Space Precision**: Adversarial re-test of dismissals, patch/library bypass, second-order effects, flag-shaped inputs; severity finalization
14. **Phase 4 — PoC Validation**: Runtime validation per High/Critical finding, discovery experiments during hunting, targeted anti-PoCs for high-impact weak dismissals
15. **Phase 5 — Advisory Writing**: High/Critical report with remediation, recall saturation summary, gap analysis, and honest coverage limitations

## Agent registry — 5 hunters, 17 OpenCode roles total

The harness has **exactly five hunter agents**. They perform vulnerability discovery. The other 12 OpenCode agents coordinate the engagement, map sources/sinks, triage, validate, and report; they are not hunters.

### The five hunters

| Hunter | Specialization | Permission Tier |
|---|---|---|
| `execution-hunter` | Command/code injection, SSTI, deserialization, executable writes | 1 — Hunter |
| `access-control-hunter` | Auth bypass, IDOR, privilege escalation, tenant escape, account takeover | 1 — Hunter |
| `data-boundary-hunter` | SQLi, SSRF, arbitrary file access, XXE, unsafe upload/import | 1 — Hunter |
| `state-integrity-hunter` | Financial/workflow abuse, races, replay, high-impact CSRF/stored XSS | 1 — Hunter |
| `trust-crypto-hunter` | Token forgery, signatures, keys, secrets, encryption, service trust | 1 — Hunter |

### Coordination and support roles (12, not hunters)

| Agent | Phase(s) | Role | Permission Tier |
|---|---|---|---|
| `orchestrator` | All | Primary driver: phase order, gates, dispatch, evidence reconciliation, reporting | 6 — Orchestrator |
| `docker-manager` | 0, 1.6 | Docker Compose lifecycle, health checks, test accounts, repository security inventory | 5 — Docker/env manager |
| `recon` | 1, 1.5 | Entry points across HTTP and non-HTTP surfaces, tech stack, auth, contracts, diagrams, prior art | 4 — Recon |
| `taint-mapper` | 2 | Source/sink enumeration, first- and second-order taint, guards, authority, realism | 2 — Analyst |
| `priority` | 2.5 | Hunter briefings, CVE correlation, patch-bypass analysis | 2 — Analyst |
| `coverage-auditor` | 2.6 | Coverage gate, evidence-ledger seeding, independent entry-point comparison | 2 — Analyst |
| `severity-scrutineer` | 3c, 3.75 | Precision triage and negative-space severity finalization | 2 — Analyst |
| `threat-modeller` | 3.5 | CORS, OAuth/OIDC, rate-limit, cross-service trust boundaries | 2 — Analyst |
| `chain-exploiter` | 3.5 | Multi-step exploit chains and capability matching | 2 — Analyst |
| `gap-closer` | 3.6 | Second-pass taint mapping, WEAK dismissal verification, exhaustive sink enumeration | 2 — Analyst |
| `poc-validator` | 4 | POC development, discovery experiments, mandatory POC-per-Critical, anti-POCs | 3 — PoC validator |
| `advisory-writer` | 5 | High/Critical advisory, recall saturation summary, gap analysis | 2 — Analyst |

That is **12 support roles** + **5 hunters** = 17 OpenCode agent files.

## Model selection

Agent stubs do not pin provider model IDs. Each stub sets only a reasoning `variant`, so agents inherit the model selected for the current opencode session.

| Roles | Variant |
|---|---|
| Orchestrator, taint mapper, five hunters, severity, gap closure, threat modeller, chain exploiter, coverage auditor, priority, recon, PoC validator, docker manager | `high` |
| Advisory writer | `medium` |

Adjust variants in the agent frontmatter if you prefer different cost/quality trade-offs.

## Permission tiers

Per-role least-privilege. Six templates at `skills/appsec-research/permissions/`:

| Tier | Scope | Bash |
|---|---|---|
| **1 — Hunter** (5) | read source, write candidates | `python3` + read-only `git log/show/diff` |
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
- `python3` (for diagnostics, quality checks, and the offline benchmark)

### Setup

1. Clone this repo:

```bash
git clone https://github.com/GerhardBotha97/appsec-research-harness.git
cd appsec-research-harness
```

2. Copy the harness into your opencode config:

```bash
# Remove legacy 13-way hunter split when upgrading
rm -f ~/.config/opencode/agents/appsec-research-{auth-bypass,business-logic,deserialization,file-upload,lfi,race-condition,rce,sqli,ssrf,ssti,xss-csrf,xxe}-hunter.md
rm -f ~/.config/opencode/agents/appsec-research-crypto-auditor.md

# Agent stubs (methodology inlined — no separate methodology/ dir needed)
mkdir -p ~/.config/opencode/agents
cp agents/*.md ~/.config/opencode/agents/

# Shared resources (evidence ledger, lessons learned, benchmark, scripts)
mkdir -p ~/.config/opencode/appsec-research-agents
cp -R shared/. ~/.config/opencode/appsec-research-agents/

# Skill (SKILL.md + 6 permission tier templates)
mkdir -p ~/.config/opencode/skills/appsec-research
cp -R skills/appsec-research/. ~/.config/opencode/skills/appsec-research/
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
# Symlink the agent stubs
for f in agents/*.md; do
  ln -sfn "$(pwd)/$f" ~/.config/opencode/agents/"$(basename "$f")"
done

# Symlink the shared resources dir
ln -sfn "$(pwd)/shared" ~/.config/opencode/appsec-research-agents

# Symlink the skill
ln -sfn "$(pwd)/skills/appsec-research" ~/.config/opencode/skills/appsec-research
```

## Usage

Start an engagement by invoking the orchestrator:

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
- **discovery_budget** (optional): Maximum active PRIMITIVE/HYPOTHESIS records per hunter (default 10)
- **experiment_budget** (optional): Discovery experiments per relevant hunter (default 3)

## Repository structure

```
appsec-research-harness/
├── agents/                                # 17 OpenCode agent stubs: 5 hunters + 12 support roles
│   ├── appsec-research-advisory-writer.md
│   ├── appsec-research-access-control-hunter.md
│   ├── appsec-research-execution-hunter.md
│   ├── ...
│   ├── appsec-research-gap-closer.md      # Closes high-impact coverage gaps
│   ├── appsec-research-orchestrator.md    # mode: primary — full Phase 0-5 methodology inlined
│   └── ... (5 hunters + 12 support roles)
├── shared/                                # Reference assets shared across agents
│   ├── EVIDENCE-LEDGER.md                 # Coverage evidence-ledger contract (EV-* records)
│   ├── LESSONS-LEARNED.md                 # Historical misses + methodological corrections
│   ├── benchmark/                         # Offline, independently adjudicated review scorer
│   │   ├── README.md
│   │   ├── score.py
│   │   ├── example.json
│   │   └── critical-cve-survey-2025-08-to-2026-11.md
│   └── scripts/
│       ├── README.md                      # Recall diagnostics contract
│       ├── REVIEW-QUALITY.md              # Defensive review-quality checks
│       ├── review-quality.py              # Entry-point comparison + property coverage
│       ├── saturation-dedup.py            # Recall diagnostics (Phase 3b)
│       └── tests/                         # Harness contract + tool regression tests
├── skills/
│   └── appsec-research/
│       ├── SKILL.md                       # Skill registration + operating constraints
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

**Key design choice vs v1**: methodologies are **inlined** into each agent stub (no separate `methodology/<id>/agent.md` files). One file per agent. Methodologies travel with their YAML frontmatter + permission tier. No symlink indirection at dispatch time.

## Quality and evaluation tooling

- **Recall diagnostics** — `shared/scripts/saturation-dedup.py` inventories executed pass files and reports cluster novelty. Low yield is a diagnostic only; it never discards records or auto-stops a hunter. See `shared/scripts/README.md`.
- **Defensive review quality** — `shared/scripts/review-quality.py` compares recon entry points against an independent HTTP/non-HTTP inventory, validates `coverage-claims.json`, and exports sampled dismissals for independent human review. See `shared/scripts/REVIEW-QUALITY.md`.
- **Offline benchmark** — `shared/benchmark/score.py` compares saved, independently adjudicated source-review results across harness versions and pass caps without launching agents or target code. See `shared/benchmark/README.md`.
- **Regression tests** — from the installed scripts directory:

```bash
cd ~/.config/opencode/appsec-research-agents/scripts
python3 -B -m unittest discover -s tests -v
```

Tests verify parsing, empty/missing passes, record retention, cluster arithmetic, CLI errors, and key cross-agent prompt contracts. They do not prove real-world vulnerability yield.

## Key design principles

1. **Evidence over assumption** — Every finding must reference specific code paths (file:line), not vague descriptions
2. **Recall and precision are separate jobs.** Recall over-reports within the High/Critical impact boundary and may retain evidence-backed primitives/hypotheses; precision verifies exploitability and final severity after composition
3. **Different questions produce different coverage.** Clean-context walks are steered by distinct investigation assignments — familiar patterns, product-specific invariants, targeted questions, then adversarial residual review — not by repeating a briefing
4. **Empty triage is a valid outcome.** A methodology that always "finds something" is a hallucination generator. An empty `verified/` directory with a non-empty `discarded.md` is success
5. **Composability awareness** — Web applications don't exist in isolation; always consider cross-service interactions, API chains, and third-party integrations
6. **Impact-prioritized, not impact-gated discovery** — Trace High/Critical paths first, but hunters may extend or challenge the initial map; unknown is not safe
7. **First-party scope** — No standalone SBOM, dependency-CVE, dependency-tree, or package-provenance audits. Inspect library behavior only to establish an actual first-party source-to-sink path, guard guarantee, or exploit prerequisite
8. **Linked coverage evidence** — Entry-point coverage, source depth, and runtime status are tracked separately and supported by stable `EV-*` records in the evidence ledger
9. **Patch-bypass analysis** — For every known patch/fix, enumerate ALL code paths that reach the same operation type and check whether each goes through the patched code
10. **Anti-POC verification** — High-impact weak dismissals get anti-POCs that would fail if the safety claim is wrong
11. **Sibling-correct-path signal** — Include a safe sibling when already observed; isolated regressions are strong precision signals

## Lessons learned

A standing record of historical misses, post-mortems, and the methodological corrections derived from them is in `shared/LESSONS-LEARNED.md`. This file is **reference material**, not a dispatched agent. Agent methodologies implement the *actionable* mandatory checks; the lessons-learned file preserves the *incident context and rationale* so that the intent of each check is unambiguous.

Two incidents documented so far:

1. **Gogs RCE-010** — PR rebase `--exec` argument injection bypassing the `git-module` `--end-of-options` library fix (one fix, two paths, one bypassed)
2. **Recall/precision methodological shift** — the move from single-pass hunting with inline realism filtering to inference fuzzing with recursive prompting (Hacker House methodology, July 2026)

## License

MIT
