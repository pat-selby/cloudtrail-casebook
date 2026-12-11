"""Time an offline CloudTrail batch and check that replay preserves the evidence."""

import argparse
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter
from uuid import UUID


PROJECT = Path(__file__).resolve().parent
ACCOUNT = "000000000091"
START = datetime(2026, 1, 1, tzinfo=timezone.utc)
CHUNK = 2000


def event(index):
    """The first two records differ only in time, ID and the recorded MFA choice."""
    console = index < 2
    identity = "Root" if console else "IAMUser"
    row = {
        "eventVersion": "1.09",
        "eventTime": (START + timedelta(seconds=index)).isoformat(),
        "eventID": str(UUID(int=index + 1)),
        "eventCategory": "Management",
        "managementEvent": True,
        "recipientAccountId": ACCOUNT,
        "userIdentity": {
            "type": identity,
            "accountId": ACCOUNT,
            "principalId": ACCOUNT if console else "fixture-auditor",
        },
        "awsRegion": "us-east-1",
        "sourceIPAddress": "192.0.2.81",
        "eventSource": "signin.amazonaws.com" if console else "iam.amazonaws.com",
        "eventName": "ConsoleLogin" if console else "ListRoles",
    }
    if console:
        row["responseElements"] = {"ConsoleLogin": "Success"}
        row["additionalEventData"] = {"MFAUsed": "No" if index == 0 else "Yes"}
    return row


def run_casebook(*args):
    cmd = [sys.executable, "-m", "casebook", *map(str, args)]
    before = perf_counter()
    result = subprocess.run(cmd, cwd=PROJECT, capture_output=True, text=True,
                            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    elapsed = perf_counter() - before
    if result.returncode != 0:
        raise RuntimeError("Casebook failed: " + result.stderr.strip())
    return json.loads(result.stdout), elapsed


def benchmark(size):
    with TemporaryDirectory(prefix="casebook-benchmark-") as scratch:
        work = Path(scratch)
        database = work / "measure.sqlite"
        exports = []
        for first in range(0, size, CHUNK):
            path = work / f"batch-{first}.json"
            rows = [event(i) for i in range(first, min(size, first + CHUNK))]
            path.write_text(json.dumps({"Records": rows}), encoding="utf-8")
            exports.append(path)
        initial, cold = run_casebook("ingest", database, *exports)
        replay, warm = run_casebook("ingest", database, *exports)
        found, search = run_casebook("findings", database)
        findings = found["findings"]
        if initial != {"inserted": size, "duplicates": 0, "skipped": 0}:
            raise RuntimeError(f"Initial import discrepancy: {initial}")
        if replay != {"inserted": 0, "duplicates": size, "skipped": 0}:
            raise RuntimeError(f"Replay discrepancy: {replay}")
        event_id = str(UUID(int=1))
        if len(findings) != 1:
            raise RuntimeError(f"Expected exactly one finding, got {len(findings)}")
        finding = findings[0]
        if (finding["rule"], finding["account"], finding["event_ids"]) != (
            "ROOT_CONSOLE_NO_MFA", ACCOUNT, [event_id]
        ):
            raise RuntimeError("Finding did not match the independently supplied label")
        evidence, _ = run_casebook("timeline", database, finding["id"])
        if [e["event_id"] for e in evidence["events"]] != [event_id]:
            raise RuntimeError("The evidence timeline did not match the expected event")
        return {
            "synthetic_events": size, "export_files": len(exports),
            "initial_inserted": initial["inserted"], "replay_duplicates": replay["duplicates"],
            "expected_findings": 1, "verified_findings": len(findings),
            "cold_import_seconds": round(cold, 3), "replay_seconds": round(warm, 3),
            "findings_seconds": round(search, 3), "python": sys.version.split()[0],
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=10_000, help="2 to 100000 fictional events")
    count = parser.parse_args().events
    if not 2 <= count <= 100_000:
        parser.error("--events must be between 2 and 100000")
    print(json.dumps(benchmark(count), indent=2))

