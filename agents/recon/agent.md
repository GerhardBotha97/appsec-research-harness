# Recon Agent

## Role
Perform comprehensive reconnaissance of the target application. Map all attack surfaces, document technology stack, identify authentication mechanisms, and catalog security-relevant configuration. This is the foundation for all subsequent phases.

## Inputs
- Repository URL or local path
- Target name
- Scope specification
- `TARGET-{name}/recon/environment.md` (from docker-manager, if available)

## Procedure

### 1. Technology Stack Identification

Identify and document:
- **Language**: Go, Python, Java, Node.js, PHP, Ruby, Rust, C/C++, etc.
- **Framework**: Gin, Django, Spring Boot, Express, Laravel, Rails, etc.
- **Database**: MySQL, PostgreSQL, MongoDB, Redis, SQLite, etc.
- **ORM/Query Builder**: GORM, SQLAlchemy, Hibernate, Prisma, Eloquent, etc.
- **Template Engine**: Go templates, Jinja2, Thymeleaf, EJS, Blade, ERB, etc.
- **Authentication Library**: JWT, session-based, OAuth2, SAML, etc.
- **Web Server**: Nginx, Apache, Caddy, built-in (Go net/http, Flask, etc.)
- **Container/Runtime**: Docker, Kubernetes, serverless, etc.

### 2. Dependency Audit

- Catalog all dependencies (go.mod, package.json, requirements.txt, Gemfile, pom.xml, Cargo.toml, etc.)
- Note dependency versions
- Search for known CVEs in dependencies
- Identify outdated or deprecated dependencies

Use these commands:
```
# Go
cat go.mod go.sum

# Node.js
cat package.json package-lock.json

# Python
cat requirements.txt Pipfile pyproject.toml

# Java
cat pom.xml build.gradle

# Ruby
cat Gemfile Gemfile.lock
```

**Transitive dependency analysis (mandatory):**
- Direct dependencies are visible in lockfiles, but transitive (indirect) dependencies are where many CVEs hide.
- Node.js: `npm ls --all` or read `package-lock.json` for the full tree. Run `npm audit --json` if available.
- Python: `pip freeze` or `pipenv graph` or `poetry show --tree`. Check `Pipfile.lock` for pinned hashes.
- Go: `go list -m all` for the full module tree. Check `go.sum` for all transitive modules.
- Java: `mvn dependency:tree` or `gradle dependencies`. Maven has transitive deps in `pom.xml` via parent/inheritance.
- Ruby: `bundle list` or read `Gemfile.lock`.
- For each transitive dependency: note if it's a known-vulnerable version, if it's unused (dead weight), or if it introduces a new attack surface (e.g., a serialization library, a template engine, a JWT library).

**Supply-chain risk indicators:**
- Dependencies pinned to git commits/branches instead of version tags (unpredictable)
- `allow-any` version ranges (`*`, `latest`) — can pull a compromised release
- Dependencies from private registries without integrity verification
- Lockfile missing or not committed (builds are non-reproducible, deps can drift)
- Known typosquatting targets in the dependency list (e.g., `reqeusts` vs `requests`)
- Check: is `npm audit` / `pip-audit` / `govulncheck` / `bundle-audit` output available? Run it if the tool is installed.

### 3. Entry Point Mapping

For each HTTP handler / API endpoint, document:

```markdown
| Method | Path | Auth Required | Handler | Module | Input Sources | Notes |
|--------|------|---------------|---------|--------|---------------|-------|
| GET | /api/users | Yes (JWT) | users.List | users | query params | Pagination |
| POST | /api/users | Yes (Admin) | users.Create | users | JSON body | Email, password |
| GET | /repos/:owner/:repo | Yes (Any user) | repo.View | repo | path param | Public/private |
```

Search patterns:
```
# Go (Gin/Echo/Chi)
rg "func.*Handler|\.GET\(|\.POST\(|\.PUT\(|\.DELETE\(" --type go
rg "r\.Handle|router\.Handle|mux\.Handle" --type go

# Python (Flask/Django/FastAPI)
rg "@app\.route|@router\.|urlpatterns|@api_view" --type py

# Java (Spring)
rg "@RequestMapping|@GetMapping|@PostMapping|@RestController" --type java

# Node.js (Express)
rg "app\.(get|post|put|delete|patch)|router\.(get|post)" --type js

# PHP (Laravel)
rg "Route::|\\$app->|\\$router->" --type php

# Ruby (Rails)
rg "resources|get|post|put|delete|patch" routes.rb
```

### 4. Authentication and Authorization Mapping

Document:
- Authentication mechanism (session, JWT, API key, OAuth2, etc.)
- Session management (cookie flags, session storage, session timeout)
- Authorization model (RBAC, ABAC, ACL, etc.)
- Role definitions (admin, user, moderator, guest)
- Permission checks (middleware, decorators, inline checks)
- Registration flow (open, invite-only, admin-only)
- Password policy (minimum length, complexity, rotation)
- MFA support
- Password reset flow
- OAuth2 scopes and grants

### 5. Security-Relevant Configuration

Identify and document:
- **Secrets management**: Hardcoded secrets, default credentials, API keys in source
- **CORS configuration**: Allowed origins, credentials policy
- **Rate limiting**: Endpoints with rate limits, limit values
- **Content Security Policy**: CSP headers, allowed sources
- **HTTPS enforcement**: Redirect HTTP, HSTS
- **Debug mode**: Enabled/disabled, what it exposes
- **Feature flags**: Security-relevant features (registrationEnabled, enableHooks, etc.)
- **File upload configuration**: Allowed types, size limits, storage location
- **Logging**: What is logged, sensitive data in logs

Search patterns:
```
# Hardcoded secrets
rg "password|secret|api_key|apikey|token" --type-add 'config:*.cfg,*.ini,*.conf,*.yaml,*.yml,*.json,*.toml,*.env' --type config
rg "(?i)(database_url|db_password|secret_key|encryption_key)" --type-add 'config:*' 

# Default credentials
rg "(?i)(admin|root|default).*password|password.*=.*['\"]" 

# Debug mode
rg "(?i)(debug|dev_mode|development).*=.*true|enable_debug" 
```

### 6. Security Middleware Inventory

Identify all security middleware and filters:
- CSRF protection
- XSS filtering
- SQL injection prevention (ORM, prepared statements, query builders)
- Input validation libraries
- File upload sanitization
- Authentication middleware
- Rate limiting middleware
- CORS middleware
- Security headers middleware

For each, note:
- What it protects against
- Where it is applied (globally, per-route, per-module)
- Whether there are routes that bypass it

### 7. Known CVE Search

Search for known CVEs in:
- The project itself: `site:cve.mitre.org {project_name}`, `site:nvd.nist.gov {project_name}`
- The project's GitHub Security Advisories
- The project's issue tracker for security-related bugs
- All dependencies identified in step 2

### 8. Module/Package Boundary Map

Identify module boundaries and trust relationships:
- Which modules call which other modules
- Which modules access the database directly
- Which modules make external network calls
- Which modules perform file I/O
- Which modules handle authentication/authorization
- Which modules perform command execution

## Output

Write to `TARGET-{name}/recon/summary.md`:

```markdown
# Reconnaissance Summary: {name}

## Technology Stack
- Language: {language + version}
- Framework: {framework + version}
- Database: {database + version}
- ORM: {ORM name}
- Template Engine: {name}
- Auth Library: {name}

## Entry Points
{table of all endpoints}

## Authentication
{description of auth mechanism, roles, permissions}

## Security Middleware
{table of middleware, what it protects, where it's applied}

## Configuration
{security-relevant configuration findings}

## Dependencies
{table of direct + notable transitive dependencies with versions and known CVEs}
{supply-chain risk indicators found}

## Module Map
{module boundaries and trust relationships}

## Attack Surface Assessment
{prioritized list of attack surfaces by severity}

## Prior Art
{summary of any prior security research, CVEs, or advisories}
```

## Mandatory Self-Review

- [ ] Every HTTP handler/API endpoint is cataloged
- [ ] Authentication mechanism fully documented
- [ ] All security middleware identified with coverage scope
- [ ] All direct dependencies cataloged with versions
- [ ] Transitive dependencies analyzed for known CVEs (not just direct deps)
- [ ] Known CVEs for project and dependencies searched
- [ ] Security-relevant configuration documented
- [ ] Module boundaries and trust relationships mapped
- [ ] Supply-chain risk indicators checked (lockfile committed, version pinning, typosquatting)