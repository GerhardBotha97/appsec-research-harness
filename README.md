# appsec-research-harness

A multi-agent application security research harness for [opencode](https://opencode.ai). Dispatches 24 specialist agents across 6 phases (0-5) to perform thorough security research of web applications, APIs, and infrastructure services.

## What it does

The harness automates the full vulnerability research lifecycle:

1. **Phase 0 — Environment Setup**: Docker Compose lifecycle, health checks, test account seeding
2. **Phase 1 — Reconnaissance**: Tech stack, entry points, auth mechanisms, security middleware, known CVEs, dependency audit
3. **Phase 1.5 — Prior Art Review**: Existing audit reports, prior fixes, scope gaps
4. **Phase 2 — Taint Mapping**: Exhaustive source/sink enumeration, first-order + second-order taint path tracing with full propagation, realism scoring, security library bypass mapping
5. **Phase 2.5 — Priority Briefing**: Per-hunter briefings, CVE pattern correlation, patch-bypass analysis
6. **Phase 2.6 — Coverage Audit**: Cross-reference taint maps against hunter assignments, verify every dismissal, flag gaps
7. **Phase 3 — Vulnerability Hunting** (parallel): 13 class-specific hunters + crypto auditor
8. **Phase 3.5 — Threat Modelling + Chain Exploitation**: Architecture-level risks (CORS, OAuth, rate-limit) + multi-step exploit chains
9. **Phase 3.6 — Gap Closure**: Second-pass taint mapping of untraced entry points, WEAK dismissal verification, exhaustive sink enumeration
10. **Phase 3.75 — Severity Scrutiny**: Reality-check severity, negative-space review of dismissed findings
11. **Phase 4 — PoC Validation**: Python/Shell POCs, anti-POCs for dismissed findings, reproducibility checks
12. **Phase 5 — Advisory Writing**: Consolidated report with remediation guidance, gap analysis, realism classification

## Agent Registry (24 agents)

| Phase | Agent | Specialization |
|---|---|---|
| 0 | `docker-manager` | Docker Compose lifecycle, health checks, test account seeding |
| 1 | `recon` | Reconnaissance, tech stack, auth, middleware, known CVEs, transitive dependency analysis |
| 2 | `taint-mapper` | Source/sink enumeration, first-order + second-order taint tracing, realism scoring |
| 2.5 | `priority` | Hunter briefings, CVE correlation, patch-bypass analysis |
| 2.6 | `coverage-auditor` | Coverage gate: taint maps vs hunter assignments, dismissal integrity |
| 3 | `sqli-hunter` | SQL injection (all variants, 16 ORMs, HQL, DQL, stored procedures) |
| 3 | `rce-hunter` | RCE, argument injection, flag-shaped input, security-library bypass |
| 3 | `auth-bypass-hunter` | Auth bypass, IDOR, SAML, OIDC, WebAuthn, privilege escalation |
| 3 | `ssrf-hunter` | SSRF, cloud metadata (IMDSv1/v2), gRPC reflection, Kubernetes API |
| 3 | `lfi-hunter` | LFI, path traversal, PHP wrapper chains, `php://filter`, `zip://` |
| 3 | `ssti-hunter` | SSTI across 16 template engines |
| 3 | `file-upload-hunter` | Unsafe uploads, polyglots, Zip Slip, extension bypass |
| 3 | `xss-csrf-hunter` | XSS, CSRF, DOM Clobbering, XS-Leaks, cache poisoning |
| 3 | `xxe-hunter` | XXE, XInclude, SVG, SAML, per-language parser config |
| 3 | `business-logic-hunter` | Price manipulation, workflow bypass, GraphQL depth, feature flags |
| 3 | `race-condition-hunter` | TOCTOU, DB races, advisory locks, Kafka/SQS, HTTP/2 single-packet |
| 3 | `deserialization-hunter` | Java/Python/PHP/Go/Node/.NET/Swift/C++ gadget chains |
| 3 | `crypto-auditor` | JWT (jku/x5u/kid injection), CBC padding oracle, ECB replay, Bleichenbacher |
| 3.5 | `threat-modeller` | CORS, OAuth/OIDC, rate-limit, cross-service trust boundaries |
| 3.5 | `chain-exploiter` | Multi-step exploit chains, mandatory finding-pair enumeration |
| 3.6 | `gap-closer` | Second-pass taint mapping, WEAK dismissal verification, coverage gap investigation, exhaustive sink enumeration |
| 3.75 | `severity-scrutineer` | Severity reality-check, negative-space review, anti-POC verification |
| 4 | `poc-validator` | POC development, mandatory POC-per-Critical, anti-POCs, prototype pollution + HTTP smuggling templates |
| 5 | `advisory-writer` | Consolidated advisory, PoC cross-check, completeness audit, gap analysis |

## Installation

### Prerequisites

- [opencode](https://opencode.ai) installed
- `gh` CLI authenticated (for target repo cloning)

### Setup

1. Clone this repo:

```bash
git clone https://github.com/GerhardBotha97/appsec-research-harness.git
```

2. Copy the files into your opencode config:

```bash
# Orchestrator methodology
cp appsec-research-harness/appsec-research-agent.md ~/.config/opencode/

# Agent definitions (subagent frontmatter + prompts)
cp appsec-research-harness/agents/*.md ~/.config/opencode/agents/

# Skill registration
cp -r appsec-research-harness/skills/appsec-research ~/.config/opencode/skills/

# Methodology dirs (what each agent reads for its full procedure)
cp -r appsec-research-harness/methodology/* ~/Desktop/research/appsec-research-agent/agents/
ln -s ~/Desktop/research/appsec-research-agent/agents ~/.config/opencode/appsec-research-agents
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
ln -s /path/to/appsec-research-harness/agents ~/.config/opencode/agents-dir  # merge approach
# or symlink individual files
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
├── appsec-research-agent.md      # Orchestrator methodology (Phase 0-5 workflow)
├── agents/                        # 25 agent .md files (frontmatter + dispatch prompt)
│   ├── appsec-research-orchestrator.md
│   ├── appsec-research-recon.md
│   ├── appsec-research-sqli-hunter.md
│   ├── appsec-research-gap-closer.md
│   └── ... (25 total)
├── methodology/                   # 24 agent methodology dirs (full procedures)
│   ├── recon/agent.md
│   ├── sqli-hunter/agent.md
│   ├── gap-closer/agent.md
│   └── ... (24 dirs, each with agent.md)
├── skills/
│   └── appsec-research/
│       └── SKILL.md               # Skill registration + agent registry
├── opencode.jsonc                 # Config snippet (add to your opencode.jsonc)
└── README.md
```

## Key design principles

1. **Evidence over assumption** — Every finding references specific code paths (file:line)
2. **Realism filter** — Reject findings requiring impossible preconditions or irrational actors
3. **Exploitability first** — Theoretical vulnerabilities without exploitable paths are informational
4. **Full path coverage** — Every taint path traced through every intermediate variable, transformation, and guard
5. **Anti-POC verification** — Dismissed findings get anti-POCs that would fail if the safety claim is wrong
6. **Patch-bypass analysis** — For every known patch, search for code paths that bypass the security boundary

## License

MIT