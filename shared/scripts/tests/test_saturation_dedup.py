"""Regression tests for recall diagnostics; no target application is executed."""

import contextlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "saturation-dedup.py"
SPEC = importlib.util.spec_from_file_location("saturation_dedup", SCRIPT)
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)


def candidate(number=1, pass_n=1, sink="worker.go:42", cls="RCE",
              kind="CANDIDATE", tag="EXEC"):
    return (
        f"## CANDIDATE-{tag}-P{pass_n}-{number:03}: Test record\n"
        f"- Kind: {kind}\n- Class: {cls}\n- Sink: {sink}\n"
    )


class RecallDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write_pass(self, text="", pass_n=1, hunter="execution-hunter"):
        directory = self.root / hunter
        directory.mkdir(exist_ok=True)
        path = directory / f"candidates-pass-{pass_n}.md"
        path.write_text(text, encoding="utf-8")
        return path

    def run_cli(self, *arguments):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = helper.main(list(arguments))
        return status, stdout.getvalue(), stderr.getvalue()

    def test_plain_record_and_kind(self):
        record = helper.parse_candidates(self.write_pass(candidate(kind="PRIMITIVE")))[0]
        self.assertEqual(record["id"], "CANDIDATE-EXEC-P1-001")
        self.assertEqual(record["kind"], "PRIMITIVE")
        self.assertEqual(record["sink"], "worker.go:42")

    def test_legacy_record_without_kind(self):
        text = candidate().replace("- Kind: CANDIDATE\n", "")
        record = helper.parse_candidates(self.write_pass(text))[0]
        self.assertEqual(record["kind"], "CANDIDATE")

    def test_both_bold_field_styles(self):
        for label in ("**Sink**:", "**Sink:**"):
            with self.subTest(label=label):
                text = candidate().replace("Sink:", label)
                record = helper.parse_candidates(self.write_pass(text))[0]
                self.assertEqual(record["sink"], "worker.go:42")

    def test_missing_fields_do_not_leak_from_next_candidate(self):
        text = "## CANDIDATE-EXEC-P1-001: Incomplete\n" + candidate(2)
        records = helper.parse_candidates(self.write_pass(text))
        self.assertEqual(records[0]["sink"], "")
        self.assertEqual(records[0]["class"], "")
        self.assertEqual(records[1]["sink"], "worker.go:42")

    def test_empty_field_does_not_consume_next_line(self):
        text = candidate().replace("- Sink: worker.go:42", "- Sink:\n- Notes: unknown")
        self.assertEqual(helper.parse_candidates(self.write_pass(text))[0]["sink"], "")

    def test_fields_do_not_leak_from_summary_section(self):
        text = "## CANDIDATE-EXEC-P1-001: Incomplete\n## Summary\n- Sink: other.go:9\n"
        self.assertEqual(helper.parse_candidates(self.write_pass(text))[0]["sink"], "")

    def test_empty_title_does_not_consume_fields(self):
        text = candidate().replace(": Test record", ":")
        record = helper.parse_candidates(self.write_pass(text))[0]
        self.assertEqual(record["title"], "")
        self.assertEqual(record["class"], "RCE")

    def test_hyphenated_hunter_tag(self):
        record = helper.parse_candidates(self.write_pass(candidate(tag="DATA-BOUNDARY")))[0]
        self.assertEqual(record["hunter"], "DATA-BOUNDARY")

    def test_malformed_header_is_not_silent_empty_pass(self):
        path = self.write_pass("## CANDIDATE-EXEC-Px-001: Broken\n")
        with self.assertRaisesRegex(ValueError, "malformed"):
            helper.parse_candidates(path)

    def test_empty_passes_and_hunters_remain_visible(self):
        self.write_pass("# Pass 1: zero records\n")
        self.write_pass("# Pass 2: zero records\n", pass_n=2)
        passes, warnings = helper.load_passes(self.root)
        self.assertEqual(passes, {"execution-hunter": {1: [], 2: []}})
        self.assertEqual(warnings, [])
        report = helper.render_report(self.root, passes, warnings, 20)
        self.assertIn("P1, P2 | 0 | 0 | N/A | — | —", report)
        self.assertIn("P2 empty", report)

    def test_missing_pass_is_different_from_empty(self):
        self.write_pass(candidate(pass_n=2), pass_n=2)
        passes, warnings = helper.load_passes(self.root)
        self.assertTrue(any("missing pass files [1]" in warning for warning in warnings))
        report = helper.render_report(self.root, passes, warnings, 20)
        self.assertIn("P2 | — | 1 | 100.0%", report)
        self.assertIn("baseline is incomplete", report)

    def test_filename_pass_mismatch_fails(self):
        self.write_pass(candidate(pass_n=2))
        with self.assertRaisesRegex(ValueError, "disagrees with filename"):
            helper.load_passes(self.root)

    def test_duplicate_id_fails_without_dropping_it(self):
        self.write_pass(candidate() + candidate())
        with self.assertRaisesRegex(ValueError, "duplicate record ID"):
            helper.load_passes(self.root)

    def test_directory_identity_handles_empty_and_nonempty_passes(self):
        self.write_pass(candidate())
        self.write_pass(pass_n=2)
        passes, _ = helper.load_passes(self.root)
        self.assertEqual(set(passes), {"execution-hunter"})
        self.assertEqual(set(passes["execution-hunter"]), {1, 2})

    def test_sink_class_cluster_normalization(self):
        records = helper.parse_candidates(self.write_pass(
            candidate(sink="`worker.go:42:7` where execution occurs", cls=" rce ")
        ))
        self.assertEqual(helper.cluster_key(records[0]), ("worker.go:42", "rce"))

    def test_same_sink_class_retains_distinct_records(self):
        self.write_pass(candidate(1) + candidate(2, kind="HYPOTHESIS"))
        passes, _ = helper.load_passes(self.root)
        records = passes["execution-hunter"][1]
        self.assertEqual(len(records), 2)
        self.assertEqual(len({helper.cluster_key(record) for record in records}), 1)

    def test_unknown_locations_are_not_merged(self):
        records = helper.parse_candidates(self.write_pass(
            candidate(1, sink="unresolved") + candidate(2, sink="unresolved")
        ))
        self.assertNotEqual(helper.cluster_key(records[0]), helper.cluster_key(records[1]))

    def test_unknown_classes_are_not_merged(self):
        records = helper.parse_candidates(self.write_pass(
            candidate(1, cls="") + candidate(2, cls="")
        ))
        self.assertNotEqual(helper.cluster_key(records[0]), helper.cluster_key(records[1]))

    def test_novelty_uses_unique_current_clusters_not_record_count(self):
        self.write_pass(candidate(sink="old.go:1"))
        self.write_pass(candidate(1, 2, "old.go:1") + candidate(2, 2, "new.go:2")
                        + candidate(3, 2, "new.go:2"), pass_n=2)
        passes, _ = helper.load_passes(self.root)
        metric = helper.pass_metrics(passes["execution-hunter"])[2]
        self.assertEqual(metric, {"records": 3, "clusters": 2, "new": 1, "novelty": 50.0})

    def test_third_pass_compares_against_entire_prior_union(self):
        self.write_pass(candidate(sink="first.go:1"))
        self.write_pass(candidate(pass_n=2, sink="second.go:2"), pass_n=2)
        self.write_pass(candidate(1, 3, "first.go:1") + candidate(2, 3, "third.go:3"), pass_n=3)
        passes, _ = helper.load_passes(self.root)
        self.assertEqual(helper.pass_metrics(passes["execution-hunter"])[3]["novelty"], 50.0)

    def test_empty_pass_does_not_reset_prior_cluster_union(self):
        self.write_pass(candidate())
        self.write_pass(pass_n=2)
        self.write_pass(candidate(pass_n=3), pass_n=3)
        passes, _ = helper.load_passes(self.root)
        self.assertEqual(helper.pass_metrics(passes["execution-hunter"])[3]["novelty"], 0.0)

    def test_low_yield_does_not_issue_automatic_stop(self):
        self.write_pass(candidate())
        self.write_pass(candidate(pass_n=2), pass_n=2)
        status, report, _ = self.run_cli(str(self.root))
        self.assertEqual(status, 0)
        self.assertIn("Low cluster yield", report)
        self.assertIn("not an automatic stop", report)
        self.assertNotIn("HALT", report)
        self.assertNotIn("PROCEED", report)

    def test_cap_is_not_reported_as_saturation(self):
        self.assertEqual(helper.MAX_RECALL_PASSES, 4)
        self.write_pass(pass_n=1)
        self.write_pass(pass_n=2)
        self.write_pass(pass_n=3)
        self.write_pass(pass_n=4)
        status, report, _ = self.run_cli(str(self.root))
        self.assertEqual(status, 0)
        self.assertIn("RECALL CAP REACHED", report)
        self.assertIn("not proof of saturation", report)

    def test_unknown_kind_is_retained_with_warning(self):
        self.write_pass(candidate(kind="OTHER"))
        passes, warnings = helper.load_passes(self.root)
        self.assertEqual(len(passes["execution-hunter"][1]), 1)
        self.assertTrue(any("unknown Kind" in warning for warning in warnings))

    def test_empty_passes_in_multiple_hunters(self):
        self.write_pass()
        self.write_pass(hunter="access-control-hunter")
        passes, _ = helper.load_passes(self.root)
        self.assertEqual(len(passes), 2)

    def test_missing_directory_and_no_files_are_input_errors(self):
        for directory in (self.root / "missing", self.root):
            with self.subTest(directory=directory):
                status, _, error = self.run_cli(str(directory))
                self.assertEqual(status, 2)
                self.assertIn("ERROR", error)

    def test_invalid_thresholds_are_argument_errors(self):
        for value in ("nan", "inf", "-1", "101", "not-a-number"):
            with self.subTest(value=value):
                status, _, _ = self.run_cli(str(self.root), value)
                self.assertEqual(status, 1)

    def test_threshold_boundary_values_are_accepted(self):
        self.write_pass()
        for value in ("0", "100"):
            with self.subTest(value=value):
                self.assertEqual(self.run_cli(str(self.root), value)[0], 0)

    def test_missing_argument_and_help(self):
        self.assertEqual(self.run_cli()[0], 1)
        self.assertEqual(self.run_cli("--help")[0], 0)

    def test_invalid_pass_filename_is_not_silently_skipped(self):
        path = self.write_pass()
        path.rename(path.with_name("candidates-pass-unknown.md"))
        with self.assertRaisesRegex(ValueError, "invalid pass filename"):
            helper.load_passes(self.root)

    def test_out_of_cap_file_warns_without_claiming_saturation(self):
        self.write_pass(pass_n=5)
        passes, warnings = helper.load_passes(self.root)
        self.assertIn(5, passes["execution-hunter"])
        self.assertTrue(any("exceeds the 4-pass" in warning for warning in warnings))
        self.assertTrue(any("missing pass files [1, 2, 3, 4]" in warning for warning in warnings))

    def test_cli_accepts_valid_unresolved_records_with_warnings(self):
        self.write_pass(candidate(sink="unresolved", kind="HYPOTHESIS"))
        status, report, error = self.run_cli(str(self.root))
        self.assertEqual(status, 0)
        self.assertEqual(error, "")
        self.assertIn("retained separately", report)
        self.assertIn("Input limitations", report)

    def test_multiple_hunters_have_independent_novelty_baselines(self):
        self.write_pass(candidate())
        self.write_pass(candidate(pass_n=2, tag="ACCESS"), pass_n=2,
                        hunter="access-control-hunter")
        passes, _ = helper.load_passes(self.root)
        metric = helper.pass_metrics(passes["access-control-hunter"])[2]
        self.assertEqual(metric["novelty"], 100.0)

    def test_third_pass_no_longer_reaches_recall_cap(self):
        for pass_n in range(1, 4):
            self.write_pass(candidate(pass_n=pass_n), pass_n=pass_n)
        status, report, _ = self.run_cli(str(self.root))
        self.assertEqual(status, 0)
        self.assertNotIn("RECALL CAP REACHED", report)
        self.assertIn("pass 4 needs a distinct untested angle", report)

    def test_fourth_pass_compares_against_union_of_first_three(self):
        for pass_n in range(1, 4):
            self.write_pass(candidate(pass_n=pass_n, sink=f"sink{pass_n}.go:1"), pass_n=pass_n)
        text = "".join(candidate(number=n, pass_n=4, sink=f"sink{n}.go:1")
                       for n in range(1, 5))
        self.write_pass(text, pass_n=4)
        passes, warnings = helper.load_passes(self.root)
        self.assertEqual(warnings, [])
        metric = helper.pass_metrics(passes["execution-hunter"])[4]
        self.assertEqual(metric, {"records": 4, "clusters": 4, "new": 1, "novelty": 25.0})
        report = helper.render_report(self.root, passes, warnings, 20)
        self.assertIn("Records P4 | Cluster novelty P4", report)
        self.assertIn("4 | 25.0% | RECALL CAP REACHED", report)

    def test_empty_fourth_pass_is_reported_as_zero_and_na(self):
        for pass_n in range(1, 5):
            self.write_pass(pass_n=pass_n)
        passes, warnings = helper.load_passes(self.root)
        self.assertEqual(warnings, [])
        report = helper.render_report(self.root, passes, warnings, 20)
        self.assertIn("P1, P2, P3, P4", report)
        self.assertIn("0 | N/A | RECALL CAP REACHED", report)

    def test_missing_fourth_pass_is_not_reported_as_executed_or_capped(self):
        for pass_n in range(1, 4):
            self.write_pass(pass_n=pass_n)
        passes, warnings = helper.load_passes(self.root)
        self.assertEqual(warnings, [])
        report = helper.render_report(self.root, passes, warnings, 20)
        row = next(line for line in report.splitlines() if line.startswith("| execution-hunter |"))
        cells = [value.strip() for value in row.split("|")[1:-1]]
        self.assertEqual(cells[1], "P1, P2, P3")
        self.assertEqual(cells[7:9], ["—", "—"])
        self.assertNotIn("RECALL CAP REACHED", report)

    def test_fourth_pass_preserves_all_record_kinds(self):
        for pass_n in range(1, 4):
            self.write_pass(pass_n=pass_n)
        text = "".join(candidate(number=n, pass_n=4, kind=kind)
                       for n, kind in enumerate(("CANDIDATE", "PRIMITIVE", "HYPOTHESIS"), 1))
        self.write_pass(text, pass_n=4)
        passes, warnings = helper.load_passes(self.root)
        records = passes["execution-hunter"][4]
        self.assertEqual(warnings, [])
        self.assertEqual(len(records), 3)
        self.assertEqual({record["kind"] for record in records},
                         {"CANDIDATE", "PRIMITIVE", "HYPOTHESIS"})
        self.assertTrue(all(record["id"].startswith("CANDIDATE-EXEC-P4-") for record in records))

    def test_fourth_pass_warns_if_third_pass_file_is_missing(self):
        self.write_pass(pass_n=1)
        self.write_pass(pass_n=2)
        self.write_pass(pass_n=4)
        _, warnings = helper.load_passes(self.root)
        self.assertTrue(any("missing pass files [3]" in warning for warning in warnings))
        self.assertFalse(any("exceeds" in warning for warning in warnings))


if __name__ == "__main__":
    unittest.main()
