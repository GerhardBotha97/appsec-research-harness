#!/usr/bin/env python3
"""Dependency-free recall diagnostics; never discard records or infer safety.

Usage: python3 saturation-dedup.py <target-findings-dir> [<novelty-threshold>]

Sink/class clusters are investigation suggestions, not duplicate verdicts.
Novelty = new unique clusters / unique clusters in the current pass, compared
with the union of earlier passes. The optional threshold (default 20 percent)
labels low yield only; coverage, unanswered questions, strategies, and budget
determine whether the orchestrator continues. Empty files record empty passes.

Exit codes: 0 report produced; 1 invalid arguments; 2 missing/invalid input.
"""

import argparse
import math
import re
import sys
from collections import defaultdict
from pathlib import Path


CANDIDATE_RE = re.compile(
    r"^##[ \t]+CANDIDATE-([A-Z][A-Z0-9-]*)-P([1-9]\d*)-(\d+):[ \t]*([^\r\n]*)$",
    re.MULTILINE,
)
SECTION_RE = re.compile(r"^#{1,2}[ \t]+", re.MULTILINE)
HEADER_RE = re.compile(r"^##[ \t]+CANDIDATE-", re.MULTILINE)
PASS_RE = re.compile(r"candidates-pass-([1-9]\d*)\.md$")
MAX_RECALL_PASSES = 4


def field(body, name):
    """Accept plain fields, **Field**: value, and **Field:** value."""
    match = re.search(
        r"^[ \t]*-[ \t]*(?:\*\*)?" + re.escape(name)
        + r"(?:\*\*)?:[ \t]*(?:\*\*)?[ \t]*([^\r\n]*)$",
        body, re.MULTILINE,
    )
    return match.group(1).strip() if match else ""


def parse_candidates(path):
    """Parse bounded sections, preserving every record and missing field."""
    text = Path(path).read_text(encoding="utf-8")
    matches = list(CANDIDATE_RE.finditer(text))
    if len(matches) != len(HEADER_RE.findall(text)):
        raise ValueError(f"{path}: malformed CANDIDATE header")
    records = []
    for match in matches:
        boundary = SECTION_RE.search(text, match.end())
        body = text[match.end():boundary.start() if boundary else len(text)]
        hunter, pass_n, number, title = match.groups()
        records.append({
            "id": f"CANDIDATE-{hunter}-P{pass_n}-{number}",
            "hunter": hunter,
            "pass": int(pass_n),
            "n": number,
            "title": title.strip(),
            "sink": field(body, "Sink"),
            "class": field(body, "Class"),
            "kind": field(body, "Kind").upper() or "CANDIDATE",
        })
    return records


def cluster_key(record):
    """Suggest a sink/class cluster without deciding root-cause equivalence."""
    sink = record["sink"].replace("`", "").replace("**", "").strip()
    location = re.match(r"(.+?):(\d+)(?=[:\s]|$)", sink)
    cls = " ".join(record["class"].lower().split())
    if not location or not cls:
        # Do not merge different unknown sinks/classes into one finding.
        return ("unclustered", record["id"])
    return (f"{location.group(1)}:{location.group(2)}", cls)


def load_passes(findings_dir):
    """Use directory/filename identity so zero-record passes remain visible."""
    files = sorted(Path(findings_dir).glob("*/candidates-pass-*.md"))
    if not files:
        raise ValueError(f"no candidates-pass-*.md files under {findings_dir}")
    by_hunter = defaultdict(dict)
    seen_ids = set()
    warnings = []
    for path in files:
        filename = PASS_RE.fullmatch(path.name)
        if not filename:
            raise ValueError(f"{path}: invalid pass filename")
        pass_n = int(filename.group(1))
        hunter = path.parent.name
        if pass_n in by_hunter[hunter]:
            raise ValueError(f"{path}: multiple files for the same hunter/pass")
        records = parse_candidates(path)
        by_hunter[hunter][pass_n] = records
        for record in records:
            if record["pass"] != pass_n:
                raise ValueError(f"{path}: {record['id']} disagrees with filename pass")
            if record["id"] in seen_ids:
                raise ValueError(f"{path}: duplicate record ID {record['id']}")
            seen_ids.add(record["id"])
            if cluster_key(record)[0] == "unclustered":
                warnings.append(f"{record['id']}: missing/unlocated sink or class; retained separately")
            if record["kind"] not in {"CANDIDATE", "PRIMITIVE", "HYPOTHESIS"}:
                warnings.append(f"{record['id']}: unknown Kind {record['kind']}; record retained")
        if pass_n > MAX_RECALL_PASSES:
            warnings.append(f"{hunter}: P{pass_n} exceeds the {MAX_RECALL_PASSES}-pass recall cap")
    for hunter, passes in by_hunter.items():
        missing = sorted(set(range(1, min(max(passes), MAX_RECALL_PASSES) + 1)) - set(passes))
        if missing:
            warnings.append(f"{hunter}: missing pass files {missing}; novelty baseline is incomplete")
    return dict(by_hunter), warnings


def pass_metrics(passes):
    """Compute diagnostic novelty over unique current-pass cluster suggestions."""
    previous = set()
    metrics = {}
    for pass_n, records in sorted(passes.items()):
        keys = {cluster_key(record) for record in records}
        new = len(keys - previous)
        metrics[pass_n] = {
            "records": len(records), "clusters": len(keys), "new": new,
            "novelty": new / len(keys) * 100 if keys else None,
        }
        previous.update(keys)
    return metrics


def cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_report(findings_dir, by_hunter, warnings, threshold):
    headers = ["Hunter", "Recorded passes", "Records P1"]
    for pass_n in range(2, MAX_RECALL_PASSES + 1):
        headers.extend([f"Records P{pass_n}", f"Cluster novelty P{pass_n}"])
    headers.append("Diagnostic")
    lines = [
        "# Recall Pass Diagnostics", "", f"Findings dir: {findings_dir}", "",
        "All records retained. Sink/class groups are suggested clusters, not duplicate verdicts.",
        "Cluster novelty is not root-cause novelty, global novelty, coverage, or proof of safety.",
        "Novelty = new unique clusters / unique clusters this pass, against all earlier passes.",
        "Empty pass: 0 records, N/A novelty. Missing file: — (pass not recorded).", "",
        "| " + " | ".join(headers) + " |",
        "|" + "---|" * len(headers),
    ]
    for hunter, passes in sorted(by_hunter.items()):
        metrics = pass_metrics(passes)
        latest = max(passes)
        last = metrics[latest]
        if latest >= MAX_RECALL_PASSES:
            diagnostic = "RECALL CAP REACHED; record residual work (not proof of saturation)"
        elif last["records"] == 0:
            diagnostic = f"P{latest} empty; review invariants, unresolved questions, coverage, and budget"
        elif last["novelty"] < threshold:
            diagnostic = f"Low cluster yield (<{threshold:g}%); review coverage/questions, not an automatic stop"
        else:
            diagnostic = "Review strategy diversity, remaining boundaries/questions, experiments, and budget"
        count = lambda p: metrics[p]["records"] if p in metrics else "—"
        novelty = lambda p: (
            "—" if p not in metrics else
            "N/A" if metrics[p]["novelty"] is None else
            f"{metrics[p]['novelty']:.1f}%"
        )
        values = [hunter, ", ".join(f"P{p}" for p in sorted(passes)), count(1)]
        for pass_n in range(2, MAX_RECALL_PASSES + 1):
            values.extend([count(pass_n), novelty(pass_n)])
        values.append(diagnostic)
        lines.append("| " + " | ".join(cell(value) for value in values) + " |")

    lines.extend([
        "", "## Orchestrator review", "",
        "Reserve selected pass-2 invariant/comparison work even after an empty pass 1.",
        "Pass 3 needs a concrete unanswered question or uncovered material boundary within budget.",
        "After pass 3, pass 4 needs a distinct untested angle on a residual material question or contradictory evidence, within remaining budget.",
        "Pass 4 does not replenish engagement-wide per-hunter record or experiment allocations.",
        "Low novelty alone cannot veto it; high novelty alone cannot justify it.",
        "Stop at the recall cap or budget/work completion; preserve blocked/deferred work.",
        "For duplicate decisions compare root cause, invariant, prerequisites, and remediation.",
    ])
    if warnings:
        lines.extend(["", "## Input limitations", ""])
        lines.extend(f"- {cell(warning)}" for warning in warnings)
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("findings_dir", type=Path)
    parser.add_argument("novelty_threshold", nargs="?", type=float, default=20.0,
                        help="low-yield diagnostic threshold only (0..100, default 20)")
    try:
        args = parser.parse_args(argv)
    except SystemExit as error:
        return 0 if error.code == 0 else 1
    threshold = args.novelty_threshold
    if not math.isfinite(threshold) or not 0 <= threshold <= 100:
        print("ERROR: novelty threshold must be a finite percentage in 0..100", file=sys.stderr)
        return 1
    if not args.findings_dir.is_dir():
        print(f"ERROR: findings dir not found: {args.findings_dir}", file=sys.stderr)
        return 2
    try:
        by_hunter, warnings = load_passes(args.findings_dir)
    except (OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    print(render_report(args.findings_dir, by_hunter, warnings, threshold))
    return 0


if __name__ == "__main__":
    sys.exit(main())
