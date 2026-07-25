# Lessons Learned

A standing record of historical misses, post-mortems, and the methodological corrections derived from them. This file is **reference material**, not a dispatched agent. Agent methodologies implement the *actionable* mandatory checks; this file preserves the *incident context and rationale* so that the intent of each check is unambiguous.

Consult this file when calibrating coverage, briefing hunters on why a check exists, or appending new incident sections after a missed finding.

---

## Incident 1: Gogs RCE-010 — PR rebase `--exec` argument injection

**Target:** Gogs (Go-based Git hosting)
**Finding:** VULN-GOGS-010 — argument injection via `--exec` flag in PR rebase path
**Class:** RCE / command injection (flag-shaped input)

### What happened

A prior fix introduced a `git-module` wrapper that appends `--end-of-options` to git commands to prevent argument injection. The fix was applied to the *common* git execution path. However, the PR rebase code path called a *different* git wrapper that did not go through the `git-module` fix. A user-supplied branch name was passed directly to `git rebase --quiet '<branch>'` with no `--end-of-options` separator. A branch named `--exec=echo POC_TEST` was interpreted as a flag, resulting in arbitrary command execution.

### Why it was missed initially

1. **Argument classification was shallow.** The hunter classified the input as a "branch name" (semantically safe label) without testing whether it could start with `-`. The "branch name" label hid the flag-shaped-input risk.
2. **Library-fix coverage was assumed, not verified.** The `git-module` `--end-of-options` fix existed, so the hunter assumed all git execution was covered. The PR rebase path bypassed the library entirely — a fact only discoverable by reading the actual call sites, not by trusting the library's existence.
3. **No sibling-correct-path comparison.** The common git path *did* have `--end-of-options`. The PR rebase path did not. A sibling-correct-path comparison would have immediately surfaced the regression: "this other path does it safely, this one doesn't — isolated regression."

### Methodological corrections (implemented in agent methodologies)

- **rce-hunter Mandatory Check 1: Argument-Level Classification** — every argument to every command-exec call must be classified as HARDCODED / DERIVED_SAFE / USER_CONTROLLED / VALIDATED. Any USER_CONTROLLED argument must be tested for flag-shaped input (can it start with `-` or `--`?). "Branch name", "tag name", "user ID" are labels, not safety guarantees.
- **sqli-hunter Mandatory Check 1: ORM Bypass Analysis** — every ORM/query builder has raw-query bypass paths. The existence of a safe parameterized API does not mean all call sites use it.
- **priority agent: Patch Bypass Analysis** — for every known patch/fix, enumerate ALL code paths that reach the same operation type and check whether each goes through the patched code. The Gogs case is the reference example: one fix, two paths, one bypassed.
- **severity-scrutineer: Patch Coverage Audit** — re-verify every referenced patch has full coverage; search for bypass call sites.
- **Recall Mode candidate schema: Sibling Correct Path field** — every candidate must name a nearby code path that does the operation safely (or state "no sibling found"). An isolated regression (sibling safe, this path not) is the strongest precision signal for triage.

### Lesson

A fix in one place is not a fix everywhere. "Validated" / "sanitized" / "library handles it" are claims that must be verified *on the actual path being investigated*, not assumed from the existence of a control on a sibling path. Argument labels ("branch name") are semantic shorthand, not safety proofs — test the shape of the input, not its label.

---

## Incident 2: Recall/precision methodological shift — inference fuzzing with recursive prompting

**Targets (reference):** Horde Framework, Django project websites, WordPress, Dropbear SSH, GitLab (Hacker House inference-fuzzing methodology, July 2026)
**Class:** Methodological — coverage and discipline failure mode

### What happened

The original harness dispatched each hunter **once** in parallel, with the realism filter applied *during* hunting. This produced a plausible-looking report that covered whatever caught the model's attention in the first few thousand tokens, missed most of the codebase, and — in the worst case — hallucinated findings to fill the gap. The failure was not intelligence; it was **coverage and discipline**.

Two failure modes dominated:

1. **Anchoring + context exhaustion.** A single pass over a large codebase anchors on the first few entry points it examines, runs out of context, and quietly stops looking. The hunter reports confidently on what it saw and is silent on what it didn't. No mechanism forced it to wander elsewhere.
2. **Realism filter killing recall.** Hunters were instructed to apply the realism filter *during* hunting — discarding "unlikely" candidates before reporting them. This suppressed exactly the long-tail findings that are the value of automated auditing. A candidate that seems unlikely in isolation may be the first link in a chain, or may be exploitable under a non-default config the hunter didn't consider.

### The correction (implemented across the harness, July 2026)

The harness was restructured to implement **inference fuzzing with recursive prompting**:

1. **Recall and precision are separate jobs, done in separate modes.** Recall over-reports with zero self-censor (high false-positive rate is by design and is not a flaw). Precision (severity-scrutineer) adjudicates the noisy candidate pool — re-opens every referenced file, re-traces the path, checks existing controls, and buckets Discard/Verified. Neither mode is asked to do the other's job.

2. **Clean-context recursion is the fuzzing mechanism.** Each hunter is dispatched N=3 times via fresh Task calls. opencode subagents start every dispatch with a clean context — this *is* the fuzzing mechanism. Wiping the context between passes is what produces variation: each pass anchors on a different entry point, wanders down a different call chain, and reasons about a different corner of the code. No single pass is complete, but the union of N passes covers ground no single pass could. Variation comes from wiping memory, not from cleverness of any one pass.

3. **Coverage-log steering.** A running `coverage-log.md` (seeded from the recon entry-point inventory) is updated after each recall pass. The next pass is briefed to steer toward remaining UNTRACED entry points — diversification, not repetition.

4. **Stopping at the knee.** A hunter's recursion halts at <20% novel candidates vs the union of prior passes (max 3). Running forever buys nothing; track new-findings-per-pass and stop at the knee of the curve.

5. **Narrow over-claims, don't discard wholesale.** A recall-mode candidate often bundles multiple claims. If a candidate claims N paths and k<N hold up, precision keeps the k real ones and explicitly refutes the other N-k individually. Never discard a whole candidate because part of it was wrong.

6. **Empty triage is success.** A methodology that always "finds something" is a hallucination generator. In the reference runs, GitLab and Dropbear SSH returned nothing exploitable — after the recall pass generated plenty of candidates for each. The precision stage held the line and returned an empty `verified/` directory with a non-empty `discarded.md`. This is a feature, not a disappointment.

7. **Sibling-correct-path field.** Every recall candidate must name a nearby code path that does the operation safely (or state "no sibling found"). This is the strongest precision signal: an isolated regression (sibling safe, this path not) is almost always a real defect; a path with no safe sibling may be intended design.

### Methodological corrections (implemented in agent methodologies)

- **Orchestrator (`appsec-research-agent.md`)** — phases restructured: 3a Recall (recursive, N=3) → 3b stopping criterion → 3c Precision. New core principles: recall/precision split, empty-triage-is-success, coverage-via-many-walks. New Phase 1.6 deterministic supply-chain. Recon diagram gate.
- **All 13 hunters** — appended "## Recall Mode (Recursive Fuzzing Pass)" section: over-report, no self-censor, CANDIDATE label, steer to UNTRACED, candidate schema with sibling-correct-path, output `candidates-pass-{k}.md`.
- **severity-scrutineer** — rewritten as dual-mode: Precision Triage (3c, primary) + Negative-Space Review (3.75, secondary). Two-bucket Discard/Verified. Narrow over-claims. Empty-triage-is-success principle.
- **coverage-auditor** — new Step 0: seed `coverage-log.md` from recon entry-point inventory (the steering input for recall).
- **gap-closer** — now reads `coverage-log.md` UNTRACED rows + `discarded.md` WEAK discards.
- **advisory-writer** — new recall saturation summary + discarded-candidates appendix (transparency about coverage and precision).
- **scripts/saturation-dedup.py** — helper that computes per-hunter novelty % and HALT/PROCEED decisions.

### Lesson

A single-pass LLM audit fails by coverage, not intelligence. The fix is not a smarter prompt — it is a fuzzing discipline: many cheap clean-context walks, recall divorced from precision, a steering log that forces diversification, and a precision stage willing to return nothing. The candidate pool is not the product; it is the input to a second, very different job. Trust nothing in recall; verify everything in precision; treat an empty result as the honest answer it is.

---

## How to append a new incident

When a missed finding is discovered post-engagement:

1. Add a new `## Incident N: {target} {finding-id} — {short title}` section.
2. Document: What happened, Why it was missed, Methodological corrections (with cross-references to the agent methodologies that implement the fix), Lesson.
3. Update the relevant agent `agent.md` files to reference the new incident in their mandatory-check rationale.
4. Keep this file as *context and rationale*; keep the *actionable checks* in the agent methodologies. The two are complementary — this file explains why a check exists, the agent methodology says what to do.