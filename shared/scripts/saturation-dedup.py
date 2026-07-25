#!/usr/bin/env python3
"""
Saturation dedup helper for the appsec-research recall loop (Phase 3b).

Reads candidate files from TARGET-{name}/findings/{hunter}/candidates-pass-*.md,
dedups by (sink file:line + vulnerability class), and reports per-hunter novelty
so the orchestrator can decide whether to halt a hunter at the knee (<20% novel
vs the union of prior passes) or run the next pass.

Usage:
    python3 saturation-dedup.py <target-findings-dir> [<novelty-threshold>]

    <target-findings-dir>   path to TARGET-{name}/findings/
    <novelty-threshold>     percent below which a hunter is considered saturated
                            (default 20, meaning <20% novel -> stop)

Exit codes:
    0  success; report printed to stdout
    1  usage error
    2  no candidate files found

The script is intentionally dependency-free (stdlib only) so it runs anywhere
python3 is available without pip installs.
"""

import os
import re
import sys
import glob
from collections import defaultdict


CANDIDATE_RE = re.compile(
    r"^##\s+CANDIDATE-([A-Z]+)-P(\d+)-(\d+):\s*(.*)$",
    re.MULTILINE,
)
SINK_RE = re.compile(r"^\s*-\s*\*?\*?Sink\*?\*?:\s*(.+?)$", re.MULTILINE)
CLASS_RE = re.compile(r"^\s*-\s*\*?\*?Class\*?\*?:\s*(.+?)$", re.MULTILINE)


def parse_candidates(path):
    """Return list of (hunter_tag, pass, n, title, sink, cls) dicts."""
    with open(path, "r", errors="replace") as f:
        text = f.read()
    cands = []
    for m in CANDIDATE_RE.finditer(text):
        hunter_tag, pass_n, cand_n, title = m.group(1), int(m.group(2)), m.group(3), m.group(4)
        # search forward from this match for the Sink and Class fields
        remainder = text[m.end():]
        sink_m = SINK_RE.search(remainder)
        cls_m = CLASS_RE.search(remainder)
        sink = sink_m.group(1).strip() if sink_m else ""
        cls = cls_m.group(1).strip() if cls_m else ""
        cands.append({
            "hunter": hunter_tag,
            "pass": pass_n,
            "n": cand_n,
            "title": title.strip(),
            "sink": sink,
            "class": cls,
        })
    return cands


def dedup_key(c):
    """Dedup by (sink file:line + class). Normalize whitespace."""
    # strip markdown backticks and surrounding spaces from sink
    sink = c["sink"].strip().strip("`")
    # collapse everything after the second colon (keep file:line, drop prose)
    # e.g. "foo.go:58 where Query is called" -> "foo.go:58"
    sink_norm = re.sub(r"^([^:]+:\d+).*$", r"\1", sink)
    cls = c["class"].strip().lower() or "unknown"
    return (sink_norm, cls)


def main():
    if len(sys.argv) < 2:
        print("Usage: saturation-dedup.py <target-findings-dir> [<novelty-threshold>]", file=sys.stderr)
        sys.exit(1)
    findings_dir = sys.argv[1]
    threshold = float(sys.argv[2]) if len(sys.argv) > 2 else 20.0

    if not os.path.isdir(findings_dir):
        print(f"ERROR: findings dir not found: {findings_dir}", file=sys.stderr)
        sys.exit(2)

    # discover all candidate files: findings/{hunter}/candidates-pass-{k}.md
    candidate_files = glob.glob(os.path.join(findings_dir, "*", "candidates-pass-*.md"))
    if not candidate_files:
        print(f"ERROR: no candidates-pass-*.md files under {findings_dir}", file=sys.stderr)
        sys.exit(2)

    # parse all candidates, group by hunter
    by_hunter = defaultdict(list)
    for cf in candidate_files:
        cands = parse_candidates(cf)
        for c in cands:
            by_hunter[c["hunter"]].append(c)

    # per-hunter novelty analysis
    report_lines = []
    report_lines.append(f"# Recall Saturation Report (threshold: <{threshold}% novel -> stop)\n")
    report_lines.append(f"Findings dir: {findings_dir}\n")
    report_lines.append("")
    report_lines.append("| Hunter | Passes run | Cand P1 | Cand P2 | Novel P2 % | Cand P3 | Novel P3 % | Saturated at | Reason |")
    report_lines.append("|---|---|---|---|---|---|---|---|---|")

    saturation = {}  # hunter -> (saturated_at_pass, reason)
    for hunter in sorted(by_hunter.keys()):
        cands = by_hunter[hunter]
        # group by pass
        by_pass = defaultdict(list)
        for c in cands:
            by_pass[c["pass"]].append(c)
        passes = sorted(by_pass.keys())

        p1_count = len(by_pass.get(1, []))
        p2_count = len(by_pass.get(2, []))
        p3_count = len(by_pass.get(3, []))

        # union of dedup keys from pass 1
        union_keys = set(dedup_key(c) for c in by_pass.get(1, []))
        novel_p2 = 0
        novel_p2_pct = 0.0
        if p2_count > 0:
            p2_keys = set(dedup_key(c) for c in by_pass.get(2, []))
            novel_p2 = len(p2_keys - union_keys)
            novel_p2_pct = (novel_p2 / p2_count * 100) if p2_count else 0.0
            union_keys = union_keys | p2_keys

        novel_p3 = 0
        novel_p3_pct = 0.0
        if p3_count > 0:
            p3_keys = set(dedup_key(c) for c in by_pass.get(3, []))
            novel_p3 = len(p3_keys - union_keys)
            novel_p3_pct = (novel_p3 / p3_count * 100) if p3_count else 0.0

        # decide saturation
        # The saturation point is the LAST PASS BEFORE the saturating pass — i.e.,
        # we halt *before* running the saturating pass. If P2's novelty vs P1 is
        # <threshold, the hunter should have stopped after P1, so saturated_at="pass 1".
        # Special case: a pass with 0 candidates is reported as "produced 0
        # candidates" rather than "<threshold% novel (0.0%)" — they are different signals.
        saturated_at = ""
        reason = ""
        max_pass = max(passes) if passes else 0
        if max_pass >= 2 and p2_count == 0:
            saturated_at = "pass 1"
            reason = "P2 produced 0 candidates — halt after P1"
        elif max_pass >= 2 and p2_count > 0 and novel_p2_pct < threshold:
            saturated_at = "pass 1"
            reason = f"P2 had <{threshold}% novel vs P1 ({novel_p2_pct:.1f}%) — halt after P1"
        elif max_pass >= 3 and p3_count == 0:
            saturated_at = "pass 2"
            reason = "P3 produced 0 candidates — halt after P2"
        elif max_pass >= 3 and p3_count > 0 and novel_p3_pct < threshold:
            saturated_at = "pass 2"
            reason = f"P3 had <{threshold}% novel vs P1∪P2 ({novel_p3_pct:.1f}%) — halt after P2"
        elif max_pass >= 3:
            saturated_at = "pass 3 (cap)"
            reason = "hit N=3 cap without saturating"
        elif max_pass == 2 and p2_count > 0 and novel_p2_pct >= threshold:
            saturated_at = "not yet — run P3"
            reason = f"still {novel_p2_pct:.1f}% novel at P2 (>= {threshold}%)"
        elif max_pass == 1:
            saturated_at = "not yet — run P2"
            reason = "only one pass so far"
        else:
            saturated_at = "unknown"
            reason = f"max_pass={max_pass}"

        saturation[hunter] = (saturated_at, reason)
        report_lines.append(
            f"| {hunter} | {max_pass} | {p1_count} | {p2_count} | {novel_p2_pct:.1f}% | {p3_count} | {novel_p3_pct:.1f}% | {saturated_at} | {reason} |"
        )

    report_lines.append("")
    report_lines.append("## Orchestrator decisions")
    report_lines.append("")
    for hunter in sorted(saturation.keys()):
        sat, reason = saturation[hunter]
        if sat.startswith("not yet"):
            report_lines.append(f"- **{hunter}**: PROCEED with next pass ({reason})")
        else:
            report_lines.append(f"- **{hunter}**: HALT ({reason})")

    print("\n".join(report_lines))


if __name__ == "__main__":
    main()