"""Compare exact labelled evidence sets for isolated input files."""
from pathlib import Path

from .events import ACCOUNT, CaseError, event_uuid, read_document
from .rules import findings
from .store import database, ingest


def signature(label):
    if not isinstance(label, dict):
        raise CaseError("a finding label must be an object")
    rule = label.get("rule")
    account = label.get("account")
    ids = label.get("event_ids")
    if not isinstance(rule, str) or not rule.strip():
        raise CaseError("a finding label needs a rule name")
    if not isinstance(account, str) or not ACCOUNT.fullmatch(account):
        raise CaseError("a finding label needs a 12-digit account")
    if not isinstance(ids, list) or not ids:
        raise CaseError("a finding label needs ordered event_ids")
    normalized = tuple(event_uuid(event_id) for event_id in ids)
    if len(normalized) != len(set(normalized)):
        raise CaseError("a finding cannot cite an event twice")
    return rule, account, normalized


def comparison(expected, actual):
    expected_keys = {signature(item) for item in expected}
    if len(expected_keys) != len(expected):
        raise CaseError("duplicate expected finding")
    actual_keys = {signature(item) for item in actual}
    if len(actual_keys) != len(actual):
        raise CaseError("detector emitted duplicate findings")
    missed = sorted(expected_keys - actual_keys)
    extra = sorted(actual_keys - expected_keys)
    def unpack(items):
        return [{"rule": rule, "account": account, "event_ids": list(ids)}
                for rule, account, ids in items]
    return {
        "tp": len(expected_keys & actual_keys), "fp": len(extra), "fn": len(missed),
        "unexpected": unpack(extra), "missing": unpack(missed),
    }


def evaluate(manifest: Path):
    manifest = manifest.resolve()
    data = read_document(manifest)
    if not isinstance(data, dict) or not isinstance(data.get("cases"), list) or not data["cases"]:
        raise CaseError("manifest needs a nonempty cases array")
    totals = {"tp": 0, "fp": 0, "fn": 0}
    cases = []
    seen = set()
    for case in data["cases"]:
        if not isinstance(case, dict) or not isinstance(case.get("file"), str):
            raise CaseError("each case needs a file name")
        if not isinstance(case.get("expected"), list):
            raise CaseError("each case needs an explicit expected array")
        local = Path(case["file"])
        path = (manifest.parent / local).resolve()
        if local.is_absolute() or not path.is_relative_to(manifest.parent) or path in seen:
            raise CaseError("case files must be unique paths inside the manifest directory")
        seen.add(path)
        with database(writable=True) as db:
            counts = ingest(db, [path])
            result = comparison(case["expected"], findings(db))
        cases.append({"file": case["file"], **counts, **result})
        for metric in totals:
            totals[metric] += result[metric]
    return {"cases": cases, "totals": totals}
