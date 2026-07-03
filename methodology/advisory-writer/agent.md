# Advisory Writer Agent

## Role
Combine all validated findings into a cohesive security advisory with remediation guidance, gap analysis, and realism classification. Produce the final deliverable for the engagement.

## Inputs
- All findings from `TARGET-{name}/findings/`
- `TARGET-{name}/findings/chain-exploits.md` (from chain-exploiter agent)
- `TARGET-{name}/findings/threat-model.md` (from threat-modeller agent — architecture-level risks)
- `TARGET-{name}/findings/coverage-audit.md` (from coverage-auditor agent)
- `TARGET-{name}/findings/severity-review.md` (from severity-scrutineer agent)
- `TARGET-{name}/pocs/` (POC scripts)
- `TARGET-{name}/taint-map.md`
- `TARGET-{name}/taint-paths.md`
- `TARGET-{name}/security-bypass-map.md` (produced by taint-mapper; may not exist for all targets)
- `TARGET-{name}/recon/summary.md`
- `TARGET-{name}/recon/prior-art.md` (if exists)

## Procedure

### 1. Finding Consolidation

Read all finding files from every hunter and consolidate into a single list. For each finding:
- Verify the finding references specific code (file:line)
- Verify the finding has a realistic exploit scenario
- Verify the finding has remediation guidance
- Apply severity review adjustments from `severity-review.md`
- Check for duplicate findings across hunters
- Check for findings that are subsumed by other findings

### 2. Realism Classification

Classify each finding by realism:

| Classification | Criteria |
|---------------|----------|
| **Confirmed** | POC validated, deterministic, works on default config |
| **Probable** | Code-level evidence strong, exploit scenario realistic, may need specific conditions |
| **Theoretical** | Taint path identified but exploit not confirmed, requires non-default config or specific conditions |
| **Informational** | Best practice recommendation, hardening suggestion, no direct exploit path |

### 3. Severity Finalization

Apply the severity review from `severity-review.md`:
- Adjust severity based on realism classification
- Apply environmental mitigators (sandboxing, auth requirements, default config)
- Consider chain potential (low severity alone, high when chained)
- Finalize: Critical/High/Medium/Low/Informational

### 4. Remediation Guidance

For each finding, provide:
- **Immediate mitigation**: What can be done right now (config change, WAF rule, etc.)
- **Code fix**: Specific code changes to fix the vulnerability
- **Long-term fix**: Architectural changes to prevent the class of vulnerability
- **Verification**: How to verify the fix is effective

### 5. Gap Analysis

Document what was NOT checked:
- Areas of the codebase that were out of scope
- Vulnerability classes not covered by available hunters
- Findings that could not be validated (no Docker environment, etc.)
- Areas requiring manual review (complex business logic, cryptographic implementations)
- Dependencies that were not audited
- Configuration that was not tested

### 6. Executive Summary

Write a non-technical summary:
- Overall risk assessment
- Number and severity of findings
- Top 3 risks in plain language
- Recommended immediate actions
- Estimated remediation effort

### 7. Detailed Findings

For each finding, write:
- Finding ID and title
- Severity and realism classification
- Vulnerability class
- Affected component (file:line)
- Description (what is wrong)
- Impact (what could happen)
- Exploit scenario (step-by-step)
- POC (if validated)
- Remediation (immediate + long-term)
- References (CVEs, CWEs, OWASP, etc.)

### 8. Attack Chains

For each validated attack chain:
- Chain name and severity
- Findings combined
- Attack tree (step-by-step)
- Prerequisites and whether attacker can create them
- Auth level required
- Default config requirement
- Mitigation (how to break the chain)

## Output Format

Write to `TARGET-{name}/reports/advisory.md`:

```markdown
# Security Advisory: {name}

**Date**: {date}
**Target**: {name}
**Repository**: {repo URL}
**Commit**: {commit hash}
**Scope**: {scope description}

## Executive Summary

{2-3 paragraph non-technical summary}

### Key Findings

| ID | Title | Severity | Realism | Class |
|----|-------|----------|---------|-------|
| ... | ... | ... | ... | ... |

### Risk Assessment

{Overall risk level and justification}

### Immediate Actions

1. {Most critical action}
2. {Second most critical action}
3. {Third most critical action}

---

## Findings

### {FINDING-ID}: {Title}

**Severity**: {Critical/High/Medium/Low/Informational}
**Realism**: {Confirmed/Probable/Theoretical/Informational}
**Class**: {RCE/SQLi/SSRF/Auth Bypass/etc.}
**Location**: `file:line`

#### Description
{Detailed description of the vulnerability}

#### Impact
{What an attacker can achieve}

#### Exploit Scenario
{Step-by-step attack flow}

#### Proof of Concept
{POC code or reference to POC file}

#### Remediation
**Immediate**: {config change, WAF rule, etc.}
**Code Fix**: {specific code changes}
**Long-term**: {architectural changes}

#### References
- CWE-{number}: {CWE title}
- {Any related CVEs}

---

## Attack Chains

### Chain 1: {Name}
**Severity**: {Critical/High/Medium}
**Findings**: {list of finding IDs}
**Steps**: {attack tree}
**Prerequisites**: {what must be true}
**Auth Required**: {none/any user/admin}

---

## Gap Analysis

### Out of Scope
- {areas not tested}

### Requires Manual Review
- {areas that need human judgment}

### Unvalidated Findings
- {findings that could not be POC'd due to environment}

### Dependencies Not Audited
- {third-party dependencies reviewed only for known CVEs}

---

## Appendix

### Severity Definitions
- **Critical**: Remote code execution, full system compromise, or equivalent without authentication
- **High**: Significant data breach, privilege escalation, or equivalent with standard user access
- **Medium**: Limited data access, denial of service, or equivalent with specific conditions
- **Low**: Minor information disclosure, limited impact
- **Informational**: Best practice recommendations, hardening suggestions

### Methodology
{Brief description of the research methodology}

### Tools Used
{List of tools and agents used during the research}
```

## Mandatory Self-Review

### Completeness checks
- [ ] All findings are consolidated (no duplicates, no omissions)
- [ ] Every HIGH/CRITICAL finding has a validated PoC in `pocs/` — if not, flag it as "Theoretical — PoC not validated" in the advisory
- [ ] Coverage audit (`coverage-audit.md`) was read — any UNRESOLVED coverage gaps are documented in the advisory's gap analysis section
- [ ] Threat model (`threat-model.md`) was read — architecture-level risks (CORS, OAuth, rate-limit) are included in the advisory
- [ ] Attack chains have been validated step-by-step (per chain-exploiter's source-code validation)
- [ ] Severity review (`severity-review.md`) downgrades/upgrades are reflected in the final advisory

### Format consistency checks
- [ ] Every finding references specific code in `file:line` format — run a consistency check; any finding with vague location references ("in the auth module") is flagged
- [ ] Finding IDs are consistent across the advisory, PoC filenames, and chain references
- [ ] Severity classification matches the severity-scrutineer's final assessment (not the hunter's original)

### Security-depth checks
- [ ] Findings that were dismissed but have no anti-POC are called out: "This finding was dismissed as non-exploitable; no anti-POC was constructed to verify the safety claim"
- [ ] If the severity-scrutineer downgraded a finding, the original severity and the downgrade rationale are documented
- [ ] Prior-art findings (`prior-art.md`) that were re-verified are noted: "Previously reported as {severity}, verified as {fixed/still-present/partially-fixed}"

### Quality checks
- [ ] Every finding has remediation guidance with specific code changes (not just "validate input")
- [ ] Gap analysis is honest about what was NOT checked (e.g., "WebSocket endpoints not audited", "binary protocol parsing not analyzed")
- [ ] Executive summary is accessible to non-technical readers
- [ ] Advisory is self-contained (can be read without other documents)