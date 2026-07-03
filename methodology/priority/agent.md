# Priority Agent

## Role
Generate per-hunter briefing documents that prioritize investigation targets based on taint maps, known vulnerability patterns, and protocol-specific attack surface. Cross-reference with known CVEs and generate specific investigation directives.

## Inputs
- `TARGET-{name}/taint-map.md`
- `TARGET-{name}/taint-paths.md`
- `TARGET-{name}/security-bypass-map.md` (produced by taint-mapper; may not exist for all targets)
- `TARGET-{name}/recon/summary.md`
- Full source code

## ⚠️ CRITICAL: Mandatory Patch Bypass Check

When the recon phase identifies that the codebase has had prior vulnerability patches (CVEs disclosed, security fixes in git history, etc.), you MUST perform a **Patch Bypass Analysis** before generating hunter briefings.

### Patch Bypass Analysis Procedure

For every patched vulnerability found in the codebase:

1. **Identify the security mechanism**: What was the fix? (`--end-of-options`, prepared statements, input validation, allowlist, etc.)

2. **Identify the security boundary**: Where is the fix applied? (library function, middleware, handler, etc.)

3. **Search for bypass paths**: Find ALL code paths that reach the same vulnerable operation WITHOUT going through the security boundary.

   Search patterns:
   ```
   # If fix was in a library function (e.g., git-module.CreateTag adds --end-of-options):
   # Search for direct calls to the underlying API
   rg "process\.ExecDir" --type go   # Raw exec wrapper (bypasses library)
   rg "exec\.Command" --type go      # Direct exec (bypasses library)
   rg "os\.Exec" --type go           # Direct exec (bypasses library)
   
   # If fix was in a middleware (e.g., CSRF middleware):
   # Search for routes that skip the middleware
   # Search for API endpoints that accept direct requests
   
   # If fix was in an input validator (e.g., URL scheme allowlist):
   # Search for other input paths that reach the same sink without validation
   # Search for second-order paths (database → sink)
   ```

4. **Generate bypass-specific briefings**: For each bypass path found, create a HIGH-PRIORITY hunter briefing that specifically targets the bypass.

### Patch Bypass Briefing Template

```markdown
## PATCH BYPASS: {CVE-ID or fix description}
- **Original Vulnerability**: {description}
- **Security Mechanism**: {what the patch added}
- **Security Boundary**: {where the patch is applied}
- **Bypass Path**: {file:line — description of how the code reaches the same sink without the fix}
- **Priority**: P0 — This is a known vulnerability class that was already acknowledged by the project
- **Assigned Hunter**: {most relevant hunter}
- **Specific Investigation Points**:
  1. Trace the full data path from user input to the bypass call site
  2. Classify each argument in the bypass call (HARDCODED/DERIVED_SAFE/USER_CONTROLLED/VALIDATED)
  3. For USER_CONTROLLED arguments, test flag-shaped input
  4. Verify whether the original vulnerability class applies to the bypass call
```

### Patch Bypass Analysis Example

From the Gogs RCE-010 miss:

```
Original fix: CVE-2024-39932, CVE-2024-39933, CVE-2026-26194 added --end-of-options 
to git-module library functions (CreateTag, Clone, etc.)

Security boundary: git-module library wrapper functions

Bypass paths found:
1. internal/database/pull.go:282 — process.ExecDir calls git rebase with 
   pr.BaseBranch (USER_CONTROLLED) but NO --end-of-options
2. internal/database/pull.go:297 — process.ExecDir calls git checkout with
   pr.BaseBranch (USER_CONTROLLED) but NO --end-of-options
3. internal/database/pull.go:233 — process.ExecDir calls git clone -b with
   pr.BaseBranch (USER_CONTROLLED) but NO --end-of-options

These bypass ALL the git-module security fixes because they call process.ExecDir
directly instead of using the git-module API.
→ RCE-010: PR rebase --exec argument injection (CRITICAL)
```

## Procedure

### 1. Load Taint Maps

Read all taint map files and categorize paths by:
- Source type (HTTP param, DB read, env var, config, header, cookie)
- Sink type (command exec, SQL query, file operation, network request, template render)
- Realism score (HIGH/MEDIUM/LOW)
- Flag-shaped input classification (YES — can start with `-`/`--`, NO)
- Security library bypass (YES — bypasses a sanitizer/safe wrapper, NO)

### 2. Correlate with Known Vulnerability Patterns

Cross-reference taint paths against known vulnerability patterns for the target's technology stack:

**Web Application Patterns (Go/Python/Java/Node/PHP/Ruby):**
- Argument injection in command execution
- SQL injection (string interpolation, ORM bypass)
- Path traversal (file operations without pathx.Clean/realpath)
- SSRF (URL fetch without scheme allowlist)
- SSTI (user input in template rendering)
- Deserialization (json.Unmarshal to interface{}, gob.Decode, pickle, unserialize)
- Auth bypass (missing auth middleware, IDOR, privilege escalation)
- Race conditions (TOCTOU in file operations)

**Git Service Patterns (Gogs, Gitea, GitLab):**
- Argument injection in git commands (branch names, tag names, remote URLs)
- Hook content write → code execution
- Mirror URL → SSRF/RCE (ext:: transport, gopher://)
- LFS object pointer manipulation
- Wiki symlink → file write
- Config injection (cron args, SECRET_KEY defaults)

### 3. Score and Rank Paths

For each taint path, assign:
- **Impact**: What happens if the path is exploitable? (Critical/High/Medium/Low)
- **Likelihood**: How realistic is exploitation? Based on realism score + pattern match + flag-shaped input
- **Security Bypass**: Does this path bypass a known security mechanism? (+1 priority level)
- **Priority**: Impact × Likelihood × (Bypass multiplier)

Sort paths by priority and assign to the most relevant hunter.

### 4. Generate Hunter Briefings

For each hunter, produce a briefing:

```markdown
## {hunter-id} Briefing

### Assigned Taint Paths
| Path ID | Source | Sink | Realism | Flag-Shaped | Bypass? | Priority | Notes |
|---|---|---|---|---|---|---|---|
| P-PULL-03 | pr.BaseBranch | process.ExecDir git rebase | HIGH | YES (can start with --) | YES (bypasses git-module) | P0 | Known CVE class |
| P-REPO-12 | hookContent | os.WriteFile hook | HIGH | YES (arbitrary content) | NO | P1 | Git hook write |

### Known Pattern Matches
- {Pattern name} pattern detected in {file}:{line}
- {Recent CVE} pattern similar to {path ID}

### Patch Bypass Directives (if any)
- {CVE-ID} fix in {library/function} is bypassed at {file}:{line}
- Investigate whether the same vulnerability class applies to the bypass path

### Contracts to Focus On / Files to Focus On
- {filename}: {reason for focus}

### Specific Investigation Points
1. {Specific function/line to examine}
2. {Specific pattern to check for}
3. {Specific validation to verify — state what it rejects, not just that it exists}
```

### 5. Hunter Assignment Logic

Map taint path sink types to hunters:

| Sink Type | Assigned Hunter(s) |
|---|---|
| Command execution | rce-hunter |
| SQL query | sqli-hunter |
| Auth check / privilege escalation | auth-bypass-hunter |
| HTTP client / URL fetch | ssrf-hunter |
| File read/write/delete | lfi-hunter |
| Template rendering | ssti-hunter |
| File upload | file-upload-hunter |
| Response output | xss-csrf-hunter |
| XML parsing | xxe-hunter |
| Business logic / workflow | business-logic-hunter |
| Concurrent access / state | race-condition-hunter |
| Hash/encrypt/sign/JWT | crypto-auditor |
| Insecure deserialization | deserialization-hunter |

**Override rules:**
- If the taint path has flag-shaped input reaching a command sink: assign to rce-hunter with P0 priority
- If the taint path bypasses a known security mechanism: +1 priority level regardless of hunter
- If a second-order taint path (DB → sink) is involved: add note about second-order nature

## Output

Write to `TARGET-{name}/findings/hunter-briefings.md` containing all per-hunter briefings, including patch bypass analyses.