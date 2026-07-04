---
name: appsec-research
description: Multi-agent application security research harness. Dispatches 24 specialist agents for recon, CVE correlation, taint mapping, prioritization, coverage auditing, per-class vulnerability hunting, threat modelling, chain exploitation, gap closure, severity scrutiny, POC validation, and advisory writing.
license: MIT
compatibility: opencode
metadata:
  audience: security-researchers
  workflow: application-security-research
  agent-count: "24"
  phases: "0-5"

resources:
  methodology: ~/.config/opencode/appsec-research-agents/
  orchestrator: ~/.config/opencode/appsec-research-agent.md

---

## Appsec-Research Agent

You are loading the application security research multi-agent harness. After loading this skill, read `~/.config/opencode/appsec-research-agent.md` for the full orchestrator instructions.

### Agent Registry

| Phase | Agent ID | Specialization |
|---|---|---|
| 0 | `docker-manager` | Docker Compose lifecycle, metadata mock, health checks |
| 1 | `recon` | Reconnaissance, tech stack, auth, middleware, known CVEs, production readiness |
| 2 | `taint-mapper` | Exhaustive source/sink enumeration, first-order + second-order taint path tracing, realism scoring, completeness audit |
| 2.5 | `priority` | Hunter briefing generation, taint path prioritization, CVE pattern correlation |
| 2.6 | `coverage-auditor` | Coverage audit: cross-reference taint maps vs hunter briefings, verify dismissals, find gaps |
| 3 | `sqli-hunter` | SQL injection (all variants) |
| 3 | `rce-hunter` | RCE, code injection, deserialization |
| 3 | `auth-bypass-hunter` | Auth bypass, IDOR, privilege escalation |
| 3 | `ssrf-hunter` | Server-side request forgery |
| 3 | `lfi-hunter` | LFI, path traversal, file operations |
| 3 | `ssti-hunter` | Server-side template injection |
| 3 | `file-upload-hunter` | Unsafe file uploads |
| 3 | `xss-csrf-hunter` | XSS, CSRF, open redirects |
| 3 | `xxe-hunter` | XML external entity injection |
| 3 | `business-logic-hunter` | Price manipulation, workflow bypass, feature misuse |
| 3 | `race-condition-hunter` | TOCTOU, transaction races, concurrency |
| 3 | `deserialization-hunter` | Insecure deserialization, gadget chains, trust boundaries, type confusion |
| 3 | `crypto-auditor` | Hash misuse, encryption flaws, JWT, key management |
| 3.5 | `threat-modeller` | Architecture-level risks: CORS, OAuth/OIDC, rate-limit, cross-service trust boundaries, third-party integrations, systemic design flaws |
| 3.5 | `chain-exploiter` | Validate attack chains, discover missed chains |
| 3.6 | `gap-closer` | Second-pass taint mapping of untraced entry points, WEAK dismissal verification, coverage gap investigation, exhaustive sink enumeration |
| 3.75 | `severity-scrutineer` | Re-examines findings' severity based on realistic exploitation conditions, environmental mitigators, and CVSS accuracy |
| 4 | `poc-validator` | POC development, validation, environment parity check |
| 5 | `advisory-writer` | Advisory writing with realism classification, gap analysis |

24 specialist agents total.

### How to Use

1. Start a new engagement by providing target info (repo URL, name, tech stack)
2. The orchestrator (AGENT.md) dispatches agents phase by phase
3. Each agent is an OpenCode subagent — invoke via `@<agent-id>` or the Task tool
4. Agents read their methodology from `~/.config/opencode/appsec-research-agents/<agent-id>/agent.md`
5. Results accumulate in `TARGET-{name}/` workspace

### Quick Start

```
@appsec-research-recon Set up a new engagement for target dotCMS. Repo: https://github.com/dotCMS/core.git
```

### Phase Flow

0. `docker-manager` → Create/start Docker environment
1. `recon` → Clone, Docker, tech stack, auth, known CVEs, production readiness
2. `taint-mapper` → Exhaustive source/sink map, first-order + second-order taint paths, realism-scored priorities, completeness audit
2.5 `priority` → Per-hunter briefings, CVE pattern correlation, investigation priorities, **patch bypass analysis**
2.6 `coverage-auditor` → Cross-reference taint paths against hunter assignments, verify every dismissed finding, flag gaps
3. (parallel) All `*-hunter` agents + `deserialization-hunter` + `crypto-auditor` → Per-class findings (with realism filter)
3.5 `threat-modeller` → Architecture-level risks: CORS, OAuth/OIDC, rate-limit, cross-service trust boundaries, third-party integrations, systemic design flaws. `chain-exploiter` → Multi-step exploit chains, missed single-point vulns exposed by chain analysis
3.6 `gap-closer` → Second-pass taint mapping of untraced entry points, WEAK dismissal verification, coverage gap investigation, exhaustive sink enumeration for dominant vuln class
3.75 `severity-scrutineer` → Reality-check severity and CVSS ratings, correct inflation, catch deflation, factor in environmental mitigators, **negative-space review of dismissed findings**
4. `poc-validator` → POC development, validation, environment parity check, **anti-POC for dismissed findings**
5. `advisory-writer` → Advisory writing with realism classification, gap analysis