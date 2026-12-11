"""Static prompt-contract checks, not measurements of vulnerability yield."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[3]
AGENTS = ROOT / "agents"
HUNTERS = ("execution", "access-control", "data-boundary", "state-integrity", "trust-crypto")


def prompt(name):
    return (AGENTS / f"appsec-research-{name}.md").read_text(encoding="utf-8")


class HarnessContractTests(unittest.TestCase):
    def test_frontmatter_present_and_markdown_fences_balanced(self):
        paths = sorted(AGENTS.glob("appsec-research-*.md"))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(agent=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertTrue(text.startswith("---\n"))
                header, separator, body = text[4:].partition("\n---\n")
                self.assertTrue(separator)
                self.assertIn("description:", header)
                self.assertIn("mode:", header)
                self.assertEqual(sum(line.startswith("```") for line in body.splitlines()) % 2, 0)

    def test_each_hunter_preserves_both_lenses_and_record_kinds(self):
        for hunter in HUNTERS:
            with self.subTest(hunter=hunter):
                text = prompt(f"{hunter}-hunter")
                for required in ("Familiar patterns", "Product-specific reasoning",
                                 "CANDIDATE/PRIMITIVE/HYPOTHESIS", "missing proof"):
                    self.assertIn(required, text)

    def test_obsolete_discovery_and_stopping_gates_are_absent(self):
        texts = [path.read_text(encoding="utf-8")
                 for path in AGENTS.glob("appsec-research-*.md")]
        texts.append((ROOT / "skills/appsec-research/SKILL.md").read_text(encoding="utf-8"))
        combined = "\n".join(texts)
        for obsolete in (
            "pass 2 produced at least 20% novel candidates",
            "at least two composable verified findings exist",
            "Two candidates with the same sink and class are the same finding",
            "TRACED-P{k}",
            "the coverage guarantee comes from the number of walks",
            "The POC does not depend on race conditions or timing",
            "at most three clean-context passes",
            "up to 3 clean-context passes",
            "Cap recall at three passes",
            "candidates-pass-{1,2,3}.md",
            "not a fourth hunter recall pass",
        ):
            with self.subTest(obsolete=obsolete):
                self.assertNotIn(obsolete, combined)

    def test_ledger_is_routed_across_discovery_and_precision(self):
        for agent in ("orchestrator", "severity-scrutineer", "chain-exploiter",
                      "gap-closer", "advisory-writer"):
            with self.subTest(agent=agent):
                self.assertIn("unresolved.md", prompt(agent))
        coverage = prompt("coverage-auditor")
        for status in ("SOURCE_REVIEWED", "NOT_TESTED", "RUNTIME_TESTED", "BLOCKED", "DEFERRED"):
            self.assertIn(status, coverage)

    def test_entry_points_contracts_and_authority_mapping_are_connected(self):
        recon = prompt("recon")
        for required in ("EP-*", "queue consumers", "stored-input consumers", "security-contracts.md"):
            self.assertIn(required, recon)
        mapper = prompt("taint-mapper")
        for required in ("IMPACT_UNRESOLVED", "security-contracts.md", "Ownership/tenant/role",
                         "subject, object, tenant"):
            self.assertIn(required, mapper)

    def test_validator_separates_discovery_behavior_and_verdict(self):
        text = prompt("poc-validator")
        for required in ("Discovery Experiment Mode", "negative/control case",
                         "probabilistic exploit can be VALIDATED", "INCONCLUSIVE", "BLOCKED",
                         "discovery-experiments.md"):
            self.assertIn(required, text)

    def test_advisory_excludes_unvalidated_detailed_claims(self):
        text = prompt("advisory-writer")
        self.assertIn("Only runtime-validated High/Critical", text)
        self.assertIn("Confirmed — probabilistic", text)
        self.assertIn("aggregate coverage limitations", text)
        self.assertNotIn("{Confirmed/Probable/Theoretical}", text)

    def test_fourth_pass_is_gated_routed_and_uses_existing_budgets(self):
        orchestrator = prompt("orchestrator")
        self.assertIn("at most four clean-context passes", orchestrator)
        self.assertIn("Pass 4 — **adversarial residual review**", orchestrator)
        self.assertIn("distinct untested angle", orchestrator)
        self.assertIn("not replenished for each pass", orchestrator)
        self.assertIn("Records P4 | Cluster novelty P4", orchestrator)
        self.assertIn("candidates-pass-{1,2,3,4}.md", prompt("severity-scrutineer"))
        skill = (ROOT / "skills/appsec-research/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Cap recall at four passes", skill)
        self.assertIn("adding pass 4 does not increase them", skill)

    def test_coverage_ledger_is_linked_and_has_one_writer(self):
        guide = (ROOT / "appsec-research-agents/EVIDENCE-LEDGER.md").read_text(encoding="utf-8")
        self.assertIn("findings/evidence-ledger.md#ev-0001", guide)
        self.assertIn("taint-paths.md#p-export-01", guide)
        self.assertIn("sole ledger writer", guide)
        for agent in ("orchestrator", "coverage-auditor", "severity-scrutineer", "advisory-writer"):
            with self.subTest(agent=agent):
                self.assertIn("findings/evidence-ledger.md", prompt(agent))

    def test_package_audit_commands_and_legacy_artifact_gates_are_absent(self):
        texts = [path.read_text(encoding="utf-8")
                 for path in AGENTS.glob("appsec-research-*.md")]
        texts.append((ROOT / "skills/appsec-research/SKILL.md").read_text(encoding="utf-8"))
        combined = "\n".join(texts)
        for removed in (
            "npm audit", "pip-audit", "govulncheck", "bundle-audit",
            "npm ls --all", "pip freeze", "poetry show --tree", "go list -m all",
            "mvn dependency:tree", "gradle dependencies", "bundle list",
            "supply-chain.md", "sbom-raw", "### 2. Dependency Audit",
            "### Phase 1.6: Deterministic Supply-Chain Audit",
            "All dependencies identified in step 2",
            "third-party dependencies reviewed only for known CVEs",
            "Dependency confusion: Does the app pull packages",
        ):
            with self.subTest(removed=removed):
                self.assertNotIn(removed, combined)

    def test_first_party_repository_checks_remain_routed_without_package_audits(self):
        for agent in ("orchestrator", "recon", "docker-manager"):
            with self.subTest(agent=agent):
                self.assertIn("recon/repository-security.md", prompt(agent))
        for agent in ("orchestrator", "docker-manager"):
            with self.subTest(raw_output_agent=agent):
                self.assertIn("recon/repository-security-raw/", prompt(agent))
        orchestrator = prompt("orchestrator")
        self.assertIn("Committed-secret scan", orchestrator)
        self.assertIn("First-party CI/build configuration", orchestrator)
        self.assertIn("must not be deleted or regenerated", orchestrator)
        self.assertIn("Installing dependencies", prompt("docker-manager"))

    def test_package_scope_exclusion_preserves_application_path_and_integration_review(self):
        skill = (ROOT / "skills/appsec-research/SKILL.md").read_text(encoding="utf-8")
        self.assertIn("Scope excludes standalone third-party package analysis", skill)
        self.assertIn("external integration trust boundaries", skill)
        self.assertIn("Inspect library behavior only when necessary", skill)
        threat_model = prompt("threat-modeller")
        self.assertIn("Standalone third-party package analysis is excluded", threat_model)
        self.assertIn("External API, webhook, SaaS, and identity-provider", threat_model)
        self.assertIn("Mandatory OAuth checks", threat_model)
        self.assertIn("webhook/artifact/update signatures", prompt("trust-crypto-hunter"))
        self.assertIn("Standalone third-party package analysis was excluded", prompt("advisory-writer"))


if __name__ == "__main__":
    unittest.main()
