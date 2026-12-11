import importlib.util
import json
from pathlib import Path
import unittest


BENCHMARK = Path(__file__).resolve().parents[2] / "benchmark"
SPEC = importlib.util.spec_from_file_location("review_score", BENCHMARK / "score.py")
scorer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scorer)


class ReviewBenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((BENCHMARK / "example.json").read_text(encoding="utf-8"))
        self.before, self.after = self.data["arms"][1]["runs"]

    def test_matched_comparison(self):
        report = scorer.score(self.data)["arms"]
        baseline = report["passes-1-to-3"]
        extended = report["passes-1-to-4"]
        self.assertEqual(baseline["recall"]["product_specific"], {"recovered": 0, "expected": 1})
        self.assertEqual(extended["recall"]["product_specific"], {"recovered": 1, "expected": 1})
        self.assertEqual(baseline["fixed_root_false_positives"], 1)
        self.assertEqual(baseline["fixed_revision_runs_with_false_positives"], 1)
        self.assertEqual(extended["fixed_revision_runs_with_false_positives"], 0)
        self.assertEqual(baseline["passes"]["1"]["first_supported"], 1)
        self.assertEqual(baseline["passes"]["1"]["exclusive_supported"], 0)
        self.assertEqual(extended["passes"]["4"], {
            "executed": 1, "tokens": 2000, "first_supported": 1, "exclusive_supported": 1,
        })
        self.assertEqual(extended["tokens_per_supported_root"], 8000)
        self.assertEqual(baseline["misses_by_stage"]["mapping"], 1)
        self.assertEqual(extended["misses_by_stage"]["mapping"], 0)

    def test_old_input_keeps_unclassified_miss_and_rejects_diagnosing_recovered_root(self):
        baseline = self.data["arms"][0]["runs"][0]
        del baseline["misses"]
        report = scorer.score(self.data)["arms"]["passes-1-to-3"]
        self.assertEqual(report["misses_by_stage"]["unclassified"], 1)
        baseline["misses"] = {"OWNERSHIP": {"stage": "triage", "evidence": "review"}}
        with self.assertRaisesRegex(ValueError, "refer only to known missed roots"):
            scorer.score(self.data)

    def test_additional_and_unresolved_are_distinct(self):
        for root, verdict in (("OTHER", "supported"), ("OPEN", "unresolved")):
            self.after["findings"].append({
                "root_cause": root, "verdict": verdict, "passes": [], "evidence": "review note",
            })
        arm = scorer.score(self.data)["arms"]["passes-1-to-4"]
        self.assertEqual(arm["additional_supported_roots"], 1)
        self.assertEqual(arm["supported_without_recall_attribution"], 1)
        self.assertEqual(arm["unresolved"], 1)
        self.assertEqual(arm["false_positives"], 0)

    def test_requires_same_trials(self):
        self.after["trial"] = 2
        with self.assertRaisesRegex(ValueError, "matrix differs"):
            scorer.score(self.data)

    def test_rejects_wrong_revision(self):
        self.before["revision"] = self.after["revision"]
        with self.assertRaisesRegex(ValueError, "revision mismatch"):
            scorer.score(self.data)

    def test_includes_other_work_in_budget(self):
        self.before["tokens_by_stage"]["other"] += 1
        with self.assertRaisesRegex(ValueError, "budget exceeded"):
            scorer.score(self.data)

    def test_rejects_attribution_to_unrecorded_pass(self):
        del self.before["tokens_by_stage"]["4"]
        with self.assertRaisesRegex(ValueError, "origin must name a recorded"):
            scorer.score(self.data)

    def test_rejects_duplicate_and_missing_evidence(self):
        self.before["findings"].append(self.before["findings"][0].copy())
        with self.assertRaisesRegex(ValueError, "duplicate root cause"):
            scorer.score(self.data)
        self.before["findings"].pop()
        self.before["findings"][0]["evidence"] = ""
        with self.assertRaisesRegex(ValueError, "missing adjudication"):
            scorer.score(self.data)

    def test_rejects_supported_claim_conflicting_with_fixed_label(self):
        self.after["findings"] = [{
            "root_cause": "OWNERSHIP", "verdict": "supported", "passes": ["1"], "evidence": "review note",
        }]
        with self.assertRaisesRegex(ValueError, "contradicts fixed label"):
            scorer.score(self.data)
