#!/usr/bin/env python3
"""Offline checks and sampling for defensive source-review artifacts."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit


EP = re.compile(r"EP-[A-Z0-9-]+")
EV = re.compile(r"EV-\d{4,}")
SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")
ENTRY = re.compile(r"^## (EV-\d{4,})[ \t]+—[ \t]+.+$", re.MULTILINE)
FIELD = re.compile(r"^- ([A-Za-z ]+):[ \t]*([^\r\n]*)$", re.MULTILINE)
LINK = re.compile(r"(?<!!)\[[^\]\n]+\]\(([^)\s]+)\)")
ANCHOR = re.compile(r'<a[ \t]+id="([^"]+)"></a>')
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
STATUSES = {
    "source": {"UNTRACED", "PARTIAL", "SOURCE_REVIEWED"},
    "runtime": {"NOT_TESTED", "RUNTIME_TESTED", "BLOCKED"},
    "resolution": {"OPEN", "HYPOTHESIS_UNRESOLVED", "REFUTED", "CONFIRMED", "BELOW_SCOPE", "DEFERRED"},
}
INITIAL = {"source": "UNTRACED", "runtime": "NOT_TESTED", "resolution": "OPEN"}
STATUS_FIELDS = {"source": "Source status", "runtime": "Runtime status", "resolution": "Resolution"}
ARTIFACT_FIELDS = {"source": "Source", "runtime": "Test", "resolution": "Decision"}
LEDGER = Path("findings/evidence-ledger.md")
RECON = Path("recon/summary.md")
DISPOSITIONS = ("SAFE", "DUPLICATE", "BELOW_SCOPE")
VERDICTS = {*DISPOSITIONS, "SUPPORTED_DEFECT", "UNRESOLVED"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON keys")
    return result


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def text(value):
    return isinstance(value, str) and bool(value.strip())


def positive_int(value):
    return type(value) is int and value > 0


def case_key(row):
    values = row["entry_point"], row["variant"], row["property"]
    require(EP.fullmatch(values[0]) and all(SLUG.fullmatch(v) for v in values[1:]),
            f"invalid entry point, variant, or property ID: {values}")
    return values


def index_entrypoints(inventory, label, *, require_ep=False):
    require(text(inventory["basis"]), f"{label}: describe the basis of the inventory")
    require(isinstance(inventory["entries"], list) and isinstance(inventory["unresolved"], list),
            f"{label}: entries and unresolved must be arrays")
    indexed = {}
    for i, row in enumerate(inventory["entries"], 1):
        fields = row["kind"], row["scope"], row["trigger"]
        require(all(text(value) for value in fields), f"{label} entry {i}: kind, scope and trigger are required")
        variant = row.get("variant", "")
        require(isinstance(variant, str) and (variant == "" or text(variant)),
                f"{label} entry {i}: variant must be a nonempty string or omitted")
        key = tuple(value.strip() for value in (*fields, variant))
        require(key not in indexed, f"{label}: duplicate entry-point identity {key}; add a distinct variant if needed")
        require(text(row["evidence"]), f"{label} entry {i}: evidence reference is required")
        if require_ep:
            ep_id = row.get("entry_point")
            require(text(ep_id) and EP.fullmatch(ep_id), f"{label} entry {i}: invalid EP ID")
        indexed[key] = row
    for i, row in enumerate(inventory["unresolved"], 1):
        require(all(text(row.get(field)) for field in ("scope", "evidence", "reason")),
                f"{label} unresolved entry {i}: scope, evidence and reason are required")
    return indexed


def compare_entrypoints(independent, recon):
    require(text(independent["revision"]) and independent["revision"] == recon["revision"], "revision mismatch")
    source = index_entrypoints(independent, "independent")
    described = index_entrypoints(recon, "recon", require_ep=True)
    shared = sorted(source.keys() & described.keys())
    return {
        "revision": independent["revision"],
        "basis": {"independent": independent["basis"], "recon": recon["basis"]},
        "matched": len(shared),
        "matches": [{"independent": source[key], "recon": described[key]} for key in shared],
        "missing_from_recon": [source[key] for key in sorted(source.keys() - described.keys())],
        "recon_only": [described[key] for key in sorted(described.keys() - source.keys())],
        "unresolved": {"independent": independent["unresolved"], "recon": recon["unresolved"]},
        "limitations": "Compares supplied evidence only; gaps require review and matches do not prove runtime reachability or complete coverage.",
    }


def markdown_body(contents):
    fence = ""
    body = []
    for line in contents.splitlines():
        marker = FENCE.match(line)
        if not fence:
            if marker:
                fence = marker[1]
            else:
                body.append(line)
        elif marker and marker[1].startswith(fence) and not marker[2].strip():
            fence = ""
    return "\n".join(body)


def supports_artifact(kind, status, path, anchor):
    if not anchor:
        return False
    if kind == "source":
        return path == Path("taint-paths.md")
    if kind == "runtime":
        return path.parts[0] == "pocs" or (status == "BLOCKED" and path == Path("recon/environment.md"))
    return path.parts[0] == "findings" and path != LEDGER


class EvidenceFiles:
    def __init__(self, root):
        self.root = root.resolve(strict=True)
        self.documents = {}

    def read(self, path):
        resolved = (self.root / path).resolve()
        require(resolved.is_relative_to(self.root) and resolved.suffix == ".md",
                f"evidence must be a Markdown file under the engagement: {path}")
        if resolved not in self.documents:
            contents = markdown_body(resolved.read_text(encoding="utf-8"))
            self.documents[resolved] = contents, Counter(ANCHOR.findall(contents))
        return self.documents[resolved]

    def link(self, ref):
        parts = urlsplit(ref)
        require(not (parts.scheme or parts.netloc or parts.query), f"non-local evidence link: {ref}")
        relative = Path(unquote(parts.path)) if parts.path else LEDGER
        require(not relative.is_absolute(), f"absolute evidence link: {ref}")
        origin = LEDGER.parent / relative if parts.path else LEDGER
        path = (self.root / origin).resolve()
        _, anchors = self.read(path)
        anchor = unquote(parts.fragment)
        require(not anchor or anchors[anchor] == 1, f"missing or ambiguous anchor: {ref}")
        return path.relative_to(self.root), anchor


def ledger_entries(files, revision):
    contents, anchors = files.read(LEDGER)
    heading = [line for line in contents.splitlines() if line.startswith("Revision: ")]
    require(heading == [f"Revision: {revision}"], "missing or mismatched ledger revision")
    entries = {}
    errors = []
    superseded = set()
    last_number = 0
    sections = list(ENTRY.finditer(contents))
    require(len(sections) == len(re.findall(r"^## EV-", contents, re.MULTILINE)),
            "malformed evidence heading")
    for i, match in enumerate(sections):
        evidence_id = match[1]
        end = sections[i + 1].start() if i + 1 < len(sections) else len(contents)
        body = contents[match.end():end]
        try:
            number = int(evidence_id.split("-")[1])
            require(number > last_number, "evidence IDs must increase in ledger order")
            last_number = number
            require(evidence_id not in entries and anchors[evidence_id.lower()] == 1,
                    "missing or duplicate evidence ID/anchor")
            field_pairs = FIELD.findall(body)
            fields = dict(field_pairs)
            require(len(fields) == len(field_pairs), "duplicate evidence field")
            require(fields["Revision"] == revision and text(fields["Provenance"]), "missing revision or provenance")
            require(text(fields["Property"]), "missing property description")
            linked = {name: [files.link(ref) for ref in LINK.findall(value)] for name, value in field_pairs}
            ep_match = re.fullmatch(r"\[(EP-[A-Z0-9-]+)\]\([^)]+\)", fields["Entry point"])
            require(ep_match and linked["Entry point"] == [(RECON, ep_match[1].lower())],
                    "entry point must link to its anchored recon record")
            key = case_key({"entry_point": ep_match[1], "variant": fields["Variant"], "property": fields["Property ID"]})
            previous = linked.get("Previous evidence", [])
            predecessor = None
            if previous:
                require(len(previous) == 1 and previous[0][0] == LEDGER, "invalid superseded evidence link")
                predecessor = previous[0][1].upper()
                earlier = entries.get(predecessor)
                require(earlier and earlier[0] == key, "superseded evidence must be earlier and cover the same property")
            statuses = {}
            for kind, allowed in STATUSES.items():
                status = fields.get(STATUS_FIELDS[kind])
                if status is None:
                    continue
                require(status in allowed, f"invalid {kind} status: {status}")
                if status != INITIAL[kind]:
                    artifacts = linked.get(ARTIFACT_FIELDS[kind], [])
                    require(any(supports_artifact(kind, status, path, anchor) for path, anchor in artifacts),
                            f"{status} needs an anchored {ARTIFACT_FIELDS[kind].lower()} artifact")
                if status == "RUNTIME_TESTED":
                    require(all(text(fields.get(name)) for name in ("Conditions", "Control", "Result")),
                            "runtime observation needs conditions, control and result")
                if status == "BLOCKED":
                    require(text(fields.get("Result")), "blocked status needs a reason")
                statuses[kind] = status
            require(statuses, "no coverage outcome recorded")
            entries[evidence_id] = key, statuses
            if predecessor:
                superseded.update((predecessor, kind) for kind in statuses)
        except (KeyError, OSError, ValueError, TypeError) as error:
            errors.append(f"{evidence_id}: {error}")
    return entries, superseded, errors


def check_coverage(root):
    files = EvidenceFiles(root)
    manifest_path = (files.root / "coverage-claims.json").resolve()
    require(manifest_path.is_relative_to(files.root), "coverage manifest must be inside the engagement")
    manifest = load_json(manifest_path)
    revision = manifest["revision"]
    require(text(revision), "coverage revision is required")
    entries, superseded, errors = ledger_entries(files, revision)
    _, recon_anchors = files.read(RECON)
    seen = set()
    for row in manifest["claims"]:
        try:
            key = case_key(row)
            require(key not in seen, "duplicate property coverage row")
            seen.add(key)
            require(recon_anchors[key[0].lower()] == 1, "entry point missing or ambiguous in recon")
            require(row["evidence"].keys() <= STATUSES.keys(), "unknown evidence field")
            for kind, allowed in STATUSES.items():
                status = row[kind]
                require(status in allowed, f"invalid {kind} status: {status}")
                evidence_id = row["evidence"].get(kind)
                if evidence_id is None and status == INITIAL[kind]:
                    continue
                record = entries.get(evidence_id)
                require(record and record[0] == key and record[1].get(kind) == status,
                        f"{kind} {status} not supported by {evidence_id or 'an evidence record'} for this property")
                require((evidence_id, kind) not in superseded, f"{kind} evidence {evidence_id} was superseded")
        except (KeyError, ValueError, TypeError) as error:
            errors.append(f"{row.get('entry_point', '?')}/{row.get('variant', '?')}/{row.get('property', '?')}: {error}")
    return {"revision": revision, "properties": len(seen), "evidence_entries": len(entries), "errors": errors}


def dismissal_sample(records, per_disposition, seed):
    require(text(seed) and positive_int(per_disposition), "sample needs a seed and positive group limit")
    require(text(records["revision"]), "sample revision is required")
    groups = {value: [] for value in DISPOSITIONS}
    ids = set()
    for row in records["dismissals"]:
        ident = row["id"]
        require(text(ident) and ident not in ids, "duplicate or missing dismissal ID")
        ids.add(ident)
        require(row["disposition"] in groups, f"{ident}: unsupported dismissal")
        case_key(row)
        require(text(row["question"]) and text(row["source"]), f"{ident}: missing review question or source")
        if row["disposition"] == "DUPLICATE":
            require(text(row.get("comparison")), f"{ident}: duplicate review needs a neutral comparison reference")
        groups[row["disposition"]].append(row)

    def order(row, stage):
        value = json.dumps([seed, stage, row["id"]])
        return hashlib.sha256(value.encode("utf-8")).digest(), row["id"]

    selected = []
    for group in groups.values():
        selected.extend(sorted(group, key=lambda row: order(row, "select"))[:per_disposition])
    return {f"R{i:03}": row for i, row in enumerate(sorted(selected, key=lambda row: order(row, "blind")), 1)}


def blind_packet(revision, sample):
    questions = []
    for ident, row in sample.items():
        fields = ("entry_point", "variant", "property", "question", "source", "comparison")
        questions.append({"review_id": ident, **{key: row[key] for key in fields if text(row.get(key))}})
    return {"revision": revision, "sample_id": sample_id(revision, sample), "reviews": questions}


def sample_id(revision, sample):
    frozen = json.dumps([revision, sample], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(frozen.encode("utf-8")).hexdigest()


def compare_dismissals(revision, sample, reviews):
    require(reviews["revision"] == revision, "review revision mismatch")
    identifier = sample_id(revision, sample)
    require(reviews["sample_id"] == identifier, "review sample changed; use the original frozen inputs")
    counts = Counter()
    outcomes = {}
    for review in reviews["reviews"]:
        ident, verdict = review["review_id"], review["verdict"]
        require(ident in sample and ident not in outcomes, f"unselected or duplicate review: {ident}")
        require(verdict in VERDICTS and text(review["evidence"]), f"{ident}: invalid verdict or missing evidence")
        original = sample[ident]["disposition"]
        outcome = "unresolved" if verdict == "UNRESOLVED" else "agreement" if verdict == original else "disagreement"
        counts[outcome] += 1
        outcomes[ident] = {
            "dismissal_id": sample[ident]["id"], "original": original, "verdict": verdict,
            "outcome": outcome, "evidence": review["evidence"],
        }
    return {
        "revision": revision, "sample_id": identifier, "selected": len(sample), "reviewed": len(outcomes),
        "pending": sorted(sample.keys() - outcomes.keys()),
        **{name: counts[name] for name in ("agreement", "disagreement", "unresolved")},
        "supported_defects_for_reconciliation": sum(item["verdict"] == "SUPPORTED_DEFECT" for item in outcomes.values()),
        "reviews": outcomes,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    entrypoints = commands.add_parser("compare-entrypoints")
    entrypoints.add_argument("independent", type=Path)
    entrypoints.add_argument("recon", type=Path)
    check = commands.add_parser("check-coverage")
    check.add_argument("engagement", type=Path)
    for command in ("sample-dismissals", "compare-dismissals"):
        sampling = commands.add_parser(command)
        sampling.add_argument("dismissals", type=Path)
        sampling.add_argument("--seed", required=True)
        sampling.add_argument("--per-disposition", type=int, default=3)
        if command == "compare-dismissals":
            sampling.add_argument("reviews", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "compare-entrypoints":
            result = compare_entrypoints(load_json(args.independent), load_json(args.recon))
        elif args.command == "check-coverage":
            result = check_coverage(args.engagement)
        else:
            records = load_json(args.dismissals)
            sample = dismissal_sample(records, args.per_disposition, args.seed)
            revision = records["revision"]
            result = (blind_packet(revision, sample) if args.command == "sample-dismissals"
                      else compare_dismissals(revision, sample, load_json(args.reviews)))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(2, f"Invalid review inputs: {error}\n")
    print(json.dumps(result, indent=2))
    return int(bool(result.get("errors")))


if __name__ == "__main__":
    sys.exit(main())
