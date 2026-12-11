#!/usr/bin/env python3
"""Score saved, independently adjudicated source reviews. Executes no targets."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys


KINDS = ("familiar", "product_specific")
PASSES = ("1", "2", "3", "4")
MISS_STAGES = ("inventory", "mapping", "review", "triage", "insufficient_evidence")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def is_count(value):
    return type(value) is int and value >= 0


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def validate_cases(cases):
    require(cases, "at least one labeled case is required")
    labels = {}
    for case_id, case in cases.items():
        require(case["revision"], f"{case_id}: revision is required")
        known, fixed = case["known"], case["fixed"]
        require(isinstance(fixed, list) and isinstance(known, dict),
                f"{case_id}: known must be an object and fixed must be an array")
        require(len(fixed) == len(set(fixed)), f"{case_id}: duplicate fixed root")
        require(not (known.keys() & set(fixed)), f"{case_id}: a root cannot be both known and fixed")
        for root, kind in known.items():
            require(kind in KINDS, f"{case_id}: unknown category for {root}")
            require(labels.setdefault(root, kind) == kind, f"{root}: inconsistent category")
    for case_id, case in cases.items():
        require(set(case["fixed"]) <= labels.keys(), f"{case_id}: fixed roots need a labeled counterpart")


def describe_misses(missed, diagnoses, context):
    require(isinstance(diagnoses, dict) and diagnoses.keys() <= missed,
            f"{context}: miss diagnoses must refer only to known missed roots")
    rows = {}
    for root in sorted(missed):
        if root not in diagnoses:
            rows[root] = {"stage": "unclassified"}
            continue
        diagnosis = diagnoses[root]
        require(diagnosis["stage"] in MISS_STAGES, f"{context}/{root}: invalid miss stage")
        evidence = diagnosis["evidence"]
        require(isinstance(evidence, str) and evidence.strip(), f"{context}/{root}: missing miss evidence")
        rows[root] = {"stage": diagnosis["stage"], "evidence": evidence}
    return rows


def score_arm(arm, cases, protocol):
    label = arm["name"]
    limit = arm["pass_limit"]
    require(arm["version"], f"{label}: version is required")
    require(type(limit) is int and 1 <= limit <= len(PASSES), f"{label}: invalid pass limit")
    totals = Counter()
    miss_stages = Counter()
    passes = {p: Counter() for p in PASSES}
    observations = []
    matrix = set()

    for run in arm["runs"]:
        case_id, trial = run["case"], run["trial"]
        key = (case_id, trial)
        context = f"{label}/{case_id}/{trial}"
        require(case_id in cases, f"{context}: unknown case")
        require(is_count(trial) and trial >= 1 and key not in matrix, f"{context}: invalid or duplicate trial")
        matrix.add(key)
        case = cases[case_id]
        require(run["revision"] == case["revision"], f"{context}: revision mismatch")
        stage_tokens = run["tokens_by_stage"]
        available = set(PASSES[:limit]) | {"other"}
        require("other" in stage_tokens and stage_tokens.keys() <= available,
                f"{context}: tokens need 'other' and only allowed pass numbers")
        require(all(is_count(n) for n in stage_tokens.values()), f"{context}: invalid tokens")
        tokens = sum(stage_tokens.values())
        require(tokens <= protocol["token_budget"], f"{context}: token budget exceeded")
        seconds = run["wall_seconds"]
        require(is_count(seconds), f"{context}: invalid wall seconds")
        totals.update(tokens=tokens, wall_seconds=seconds, runs=1)

        for stage, count in stage_tokens.items():
            if stage != "other":
                passes[stage].update(executed=1, tokens=count)
        for category in case["known"].values():
            totals[f"{category}_expected"] += 1

        seen = set()
        recovered = []
        refuted = []
        for finding in run["findings"]:
            root, verdict, origins = finding["root_cause"], finding["verdict"], finding["passes"]
            require(isinstance(root, str) and root.strip() and root not in seen,
                    f"{context}: empty, invalid or duplicate root cause {root!r}")
            seen.add(root)
            require(finding["evidence"], f"{context}/{root}: missing adjudication reference")
            require(isinstance(origins, list) and len(origins) == len(set(origins))
                    and set(origins) <= (stage_tokens.keys() - {"other"}),
                    f"{context}/{root}: origin must name a recorded recall pass")
            require(verdict in {"supported", "refuted", "unresolved"}, f"{context}/{root}: invalid verdict")
            if verdict == "refuted":
                refuted.append(root)
                totals["false_positives"] += 1
                totals["fixed_root_false_positives"] += int(root in case["fixed"])
                continue
            if verdict == "unresolved":
                totals["unresolved"] += 1
                continue
            require(root not in case["fixed"], f"{context}/{root}: supported contradicts fixed label")
            totals["supported_roots"] += 1
            if root in case["known"]:
                recovered.append(root)
                totals[f"{case['known'][root]}_recovered"] += 1
            else:
                totals["additional_supported_roots"] += 1
            if origins:
                passes[min(origins)]["first_supported"] += 1
                if len(origins) == 1:
                    passes[origins[0]]["exclusive_supported"] += 1
            else:
                totals["supported_without_recall_attribution"] += 1

        if case["fixed"]:
            totals["fixed_revision_runs"] += 1
            totals["fixed_revision_runs_with_false_positives"] += int(bool(refuted))
        missed = case["known"].keys() - set(recovered)
        diagnoses = describe_misses(missed, run.get("misses", {}), context)
        miss_stages.update(diagnosis["stage"] for diagnosis in diagnoses.values())
        observations.append({
            "case": case_id, "trial": trial, "known_recovered": sorted(recovered),
            "known_missed": sorted(missed), "miss_diagnoses": diagnoses,
            "false_positives": sorted(refuted),
        })

    require({case_id for case_id, _ in matrix} == cases.keys(), f"{label}: missing labeled cases")
    counts = (
        "runs", "supported_roots", "additional_supported_roots", "false_positives",
        "unresolved", "fixed_root_false_positives", "fixed_revision_runs",
        "fixed_revision_runs_with_false_positives", "supported_without_recall_attribution",
        "tokens", "wall_seconds",
    )
    return matrix, {
        **{name: totals[name] for name in counts},
        "version": arm["version"], "pass_limit": limit,
        "misses_by_stage": {stage: miss_stages[stage] for stage in (*MISS_STAGES, "unclassified")},
        "recall": {
            kind: {"recovered": totals[f"{kind}_recovered"], "expected": totals[f"{kind}_expected"]}
            for kind in KINDS
        },
        "tokens_per_supported_root": (
            round(totals["tokens"] / totals["supported_roots"], 2)
            if totals["supported_roots"] else None
        ),
        "passes": {
            p: {name: stats[name] for name in ("executed", "tokens", "first_supported", "exclusive_supported")}
            for p, stats in passes.items()
        },
        "observations": sorted(observations, key=lambda row: (row["case"], row["trial"])),
    }


def score(data):
    protocol = data["protocol"]
    require(protocol["model"] and protocol["scope"], "model and scope are required")
    require(is_count(protocol["token_budget"]) and protocol["token_budget"] > 0, "invalid token budget")
    cases = data["cases"]
    validate_cases(cases)
    require(len(data["arms"]) >= 2, "at least two comparison arms are required")
    reports = {}
    baseline_matrix = None
    for arm in data["arms"]:
        label = arm["name"]
        require(label and label not in reports, f"empty or duplicate arm name: {label!r}")
        matrix, report = score_arm(arm, cases, protocol)
        if baseline_matrix is None:
            baseline_matrix = matrix
        require(matrix == baseline_matrix, f"{label}: case/trial matrix differs across arms")
        reports[label] = report
    return {"protocol": protocol, "arms": reports}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("comparison", type=Path, help="JSON manifest with saved, adjudicated results")
    args = parser.parse_args()
    try:
        data = json.loads(args.comparison.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
        report = score(data)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"Invalid comparison: {error}\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
