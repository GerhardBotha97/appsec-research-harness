import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "review-quality.py"
SPEC = importlib.util.spec_from_file_location("review_quality", SCRIPT)
quality = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(quality)


KEY = {"entry_point": "EP-001", "variant": "worker", "property": "tenant"}


def evidence(number=1, variant="worker", revision="fixture", details="", previous="none"):
    return f"""
<a id="ev-{number:04}"></a>
## EV-{number:04} — Export review

- Entry point: [EP-001](../recon/summary.md#ep-001)
- Variant: {variant}
- Property ID: tenant
- Property: Preserve tenant boundary
- Revision: {revision}
- Provenance: Source reviewer
{details}
- Previous evidence: {previous}
"""


SOURCE = """- Source status: SOURCE_REVIEWED
- Source: [P-01](../taint-paths.md#p-01)"""


class CoverageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.write("recon/summary.md", '<a id="ep-001"></a>EP-001')
        self.write("taint-paths.md", '<a id="p-01"></a>')
        self.claim = {**KEY, "source": "SOURCE_REVIEWED", "runtime": "NOT_TESTED", "resolution": "OPEN",
                      "evidence": {"source": "EV-0001"}}

    def write(self, location, content):
        path = self.root / location
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def check(self, *entries, revision="fixture"):
        self.write("findings/evidence-ledger.md", "# Evidence ledger\nRevision: fixture\n" + "".join(entries))
        self.write("coverage-claims.json", json.dumps({"revision": revision, "claims": [self.claim]}))
        return quality.check_coverage(self.root)["errors"]

    def test_source_evidence_does_not_require_runtime_evidence(self):
        self.assertEqual(self.check(evidence(details=SOURCE)), [])

    def test_evidence_on_sibling_cannot_upgrade_claim(self):
        errors = self.check(evidence(variant="interactive", details=SOURCE))
        self.assertIn("not supported by EV-0001 for this property", errors[0])

    def test_broken_or_fenced_anchor_is_not_support(self):
        for contents in ("no anchor", '```html\n<a id="p-01"></a>\n```'):
            with self.subTest(contents=contents):
                self.write("taint-paths.md", contents)
                errors = self.check(evidence(details=SOURCE))
                self.assertIn("missing or ambiguous anchor", errors[0])

    def test_mismatched_revision(self):
        self.assertIn("missing revision", self.check(evidence(revision="stale", details=SOURCE))[0])
        with self.assertRaisesRegex(ValueError, "ledger revision"):
            self.check(evidence(details=SOURCE), revision="stale")

    def test_runtime_requires_anchored_test_and_actual_observation(self):
        self.claim["runtime"] = "RUNTIME_TESTED"
        self.claim["evidence"]["runtime"] = "EV-0001"
        test = SOURCE + "\n- Runtime status: RUNTIME_TESTED\n- Test: [T-1](../pocs/results.md#t-1)"
        self.write("pocs/results.md", '<a id="t-1"></a>')
        errors = self.check(evidence(details=test))
        self.assertIn("conditions, control and result", errors[0])
        self.assertEqual(self.check(evidence(details=test + "\n- Conditions: fixture\n- Control: baseline\n- Result: unchanged")), [])

    def test_decision_does_not_substitute_for_trace(self):
        self.write("findings/decision.md", '<a id="p-01"></a>')
        errors = self.check(evidence(details=SOURCE.replace("../taint-paths.md", "decision.md")))
        self.assertIn("needs an anchored source artifact", errors[0])

    def test_superseded_status_cannot_back_current_claim(self):
        correction = SOURCE.replace("SOURCE_REVIEWED", "PARTIAL")
        entries = evidence(details=SOURCE), evidence(
            2, details=correction, previous="[EV-0001](#ev-0001)",
        )
        self.assertIn("was superseded", self.check(*entries)[0])
        self.claim.update(source="PARTIAL", evidence={"source": "EV-0002"})
        self.assertEqual(self.check(*entries), [])

    def test_links_cannot_leave_engagement(self):
        errors = self.check(evidence(details=SOURCE.replace("../taint-paths.md", "https://example.org/report.md")))
        self.assertIn("non-local evidence link", errors[0])


class ReviewQualityTests(unittest.TestCase):
    def test_entrypoint_comparison_keeps_http_and_non_http_results(self):
        health = {"kind": "http", "scope": "public", "trigger": "GET /status", "evidence": "openapi.yaml:10"}
        queue = {"kind": "queue", "scope": "exports", "trigger": "requested", "evidence": "worker.yaml:8"}
        cli = {"kind": "cli", "scope": "management", "trigger": "reindex", "evidence": "commands.py:22",
               "entry_point": "EP-002"}
        independent_gap = {"scope": "maintenance", "evidence": "jobs.yaml:4", "reason": "dynamic schedule"}
        recon_gap = {"scope": "plugins", "evidence": "extensions.ts:18", "reason": "deployment configuration"}
        compared_health = {**health, "evidence": "server.rb:45", "entry_point": "EP-001"}
        report = quality.compare_entrypoints(
            {"revision": "rev", "basis": "service contracts", "entries": [health, queue],
             "unresolved": [independent_gap]},
            {"revision": "rev", "basis": "source review", "entries": [compared_health, cli],
             "unresolved": [recon_gap]},
        )
        self.assertEqual(report["matched"], 1)
        self.assertEqual(report["matches"], [{"independent": health, "recon": compared_health}])
        self.assertEqual(report["missing_from_recon"], [queue])
        self.assertEqual(report["recon_only"], [cli])
        self.assertEqual(report["unresolved"], {"independent": [independent_gap], "recon": [recon_gap]})

    def test_same_trigger_stays_distinct_by_kind_scope_and_variant(self):
        base = {"kind": "rpc", "scope": "public", "trigger": "Refresh", "evidence": "registry"}
        distinct = [{**base, "kind": "cli"}, {**base, "scope": "admin"}, {**base, "variant": "fallback"}]
        header = {"revision": "rev", "basis": "inventory", "unresolved": []}
        report = quality.compare_entrypoints(
            {**header, "entries": [base, *distinct]},
            {**header, "entries": [{**base, "entry_point": "EP-001"}]},
        )
        self.assertCountEqual(report["missing_from_recon"], distinct)
        self.assertEqual(report["matched"], 1)

    def test_inventory_rejects_mixed_revisions_and_ambiguous_entries(self):
        row = {"kind": "schedule", "scope": "worker", "trigger": "nightly", "evidence": "jobs.yaml"}
        header = {"revision": "rev", "basis": "inventory", "entries": [row], "unresolved": []}
        with self.assertRaisesRegex(ValueError, "revision mismatch"):
            quality.compare_entrypoints(header, {**header, "revision": "other"})
        with self.assertRaisesRegex(ValueError, "duplicate entry-point identity"):
            quality.compare_entrypoints({**header, "entries": [row, {**row, "trigger": " nightly "}]}, header)

    def test_empty_inventories_preserve_unresolved_trigger_information(self):
        unresolved = {"kind": "webhook", "scope": "events", "evidence": "events.yaml",
                      "reason": "subscription registers at deploy time"}
        header = {"revision": "rev", "basis": "inventory", "entries": [], "unresolved": []}
        report = quality.compare_entrypoints(header, {**header, "unresolved": [unresolved]})
        self.assertEqual(report["unresolved"], {"independent": [], "recon": [unresolved]})
        self.assertEqual(report["matched"], 0)

    def test_recon_entry_requires_stable_id_and_artifact_evidence(self):
        row = {"kind": "plugin", "scope": "loader", "trigger": "loaded", "evidence": "plugin-registry"}
        header = {"revision": "rev", "basis": "inventory", "entries": [], "unresolved": []}
        with self.assertRaisesRegex(ValueError, "invalid EP ID"):
            quality.compare_entrypoints(header, {**header, "entries": [row]})
        with self.assertRaisesRegex(ValueError, "evidence reference is required"):
            quality.compare_entrypoints({**header, "entries": [{**row, "evidence": ""}]}, header)

    def sample_input(self):
        rows = [
            {**KEY, "id": f"private-{group}-{n}", "disposition": group,
             "question": "Does the same tenant rule apply?", "source": f"app.go:{n}",
             "comparison": "other.go:8", "reason": "internal verdict"}
            for group in quality.DISPOSITIONS for n in range(1, 5)
        ]
        return {"revision": "fixture", "dismissals": rows}

    def test_sampling_is_reproducible_stratified_and_blinded(self):
        data = self.sample_input()
        chosen = quality.dismissal_sample(data, 2, "pinned")
        self.assertEqual(len(chosen), 6)
        self.assertEqual({group: sum(row["disposition"] == group for row in chosen.values())
                          for group in quality.DISPOSITIONS}, {group: 2 for group in quality.DISPOSITIONS})
        data["dismissals"].reverse()
        self.assertEqual(quality.dismissal_sample(data, 2, "pinned"), chosen)
        blind = json.dumps(quality.blind_packet("fixture", chosen))
        for private in ("private-", "internal verdict", "disposition"):
            self.assertNotIn(private, blind)

    def test_partial_dismissal_replies_distinguish_disagreement_and_pending(self):
        chosen = quality.dismissal_sample(self.sample_input(), 1, "pinned")
        first, second, third = chosen.keys()
        report = quality.compare_dismissals("fixture", chosen, {
            "revision": "fixture", "sample_id": quality.blind_packet("fixture", chosen)["sample_id"],
            "reviews": [
                {"review_id": first, "verdict": "SUPPORTED_DEFECT", "evidence": "app.go:2"},
                {"review_id": second, "verdict": "UNRESOLVED", "evidence": "missing binding"},
            ],
        })
        self.assertEqual(report["disagreement"], 1)
        self.assertEqual(report["unresolved"], 1)
        self.assertEqual(report["supported_defects_for_reconciliation"], 1)
        self.assertEqual(report["pending"], [third])

    def test_different_frozen_sample_cannot_accept_old_reviewer_reply(self):
        data = self.sample_input()
        chosen = quality.dismissal_sample(data, 1, "pinned")
        answers = {"revision": "fixture", "sample_id": quality.blind_packet("fixture", chosen)["sample_id"],
                   "reviews": []}
        next(iter(chosen.values()))["source"] = "different.go:5"
        with self.assertRaisesRegex(ValueError, "sample changed"):
            quality.compare_dismissals("fixture", chosen, answers)
