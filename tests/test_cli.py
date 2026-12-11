"""Exercise the same commands an analyst runs, using only local temporary files."""

import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
EXAMPLES = PROJECT / "examples"


def load_example(name):
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def signature(finding):
    return finding["rule"], finding["account"], tuple(finding["event_ids"])


class CasebookCliTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.db = self.work / "investigation.sqlite"

    def command(self, *args, status=0):
        result = subprocess.run(
            [sys.executable, "-m", "casebook", *map(str, args)],
            cwd=PROJECT,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
            check=False,
        )
        self.assertEqual(status, result.returncode, msg=result.stdout + result.stderr)
        if status == 2:
            self.assertTrue((result.stderr or result.stdout).strip())
            self.assertNotIn("Traceback (most recent call last)", result.stderr)
            return
        return json.loads(result.stdout)

    def write(self, name, value):
        path = self.work / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def records_file(self, name, *records):
        return self.write(name, {"Records": records})

    def findings(self, database=None):
        return self.command("findings", database or self.db)["findings"]

    def test_demo_and_reference_evaluation(self):
        self.assertIsInstance(self.command("demo"), dict)
        totals = self.command("evaluate")["totals"]
        self.assertEqual((totals["tp"], totals["fp"], totals["fn"]), (2, 0, 0))

    def test_replay_findings_and_evidence_timeline(self):
        review = EXAMPLES / "review.json"
        initial = self.command("ingest", self.db, review)
        self.assertEqual((initial["inserted"], initial["duplicates"], initial["skipped"]), (5, 0, 0))
        replay = self.command("ingest", self.db, review)
        self.assertEqual((replay["inserted"], replay["duplicates"]), (0, 5))
        findings = self.findings()
        labels = load_example("labels.json")["cases"][0]["expected"]
        self.assertCountEqual(map(signature, findings), map(signature, labels))
        for finding in findings:
            events = self.command("timeline", self.db, finding["id"])["events"]
            evidence = [e["event_id"] for e in events if e["event_id"] in finding["event_ids"]]
            self.assertEqual(evidence, finding["event_ids"])
            times = [datetime.fromisoformat(e["time"].replace("Z", "+00:00")) for e in events]
            self.assertEqual(times, sorted(times))
            self.assertTrue(all(t.utcoffset() == timedelta(0) for t in times))

    def test_clean_and_empty_exports_have_no_findings(self):
        for name, count in (("empty.json", 0), ("clean.json", 20)):
            with self.subTest(file=name):
                result = self.command("ingest", self.db, EXAMPLES / name)
                self.assertEqual(result["inserted"], count)
                self.assertEqual(self.findings(), [])

    def test_reading_missing_database_never_creates_it(self):
        self.command("findings", self.db, status=2)
        self.assertFalse(self.db.exists())
        self.command("timeline", self.db, "unknown", status=2)
        self.assertFalse(self.db.exists())

    def test_gzip_export_and_plain_replay_agree(self):
        source = EXAMPLES / "review.json"
        zipped = self.work / "review.json.gz"
        zipped.write_bytes(gzip.compress(source.read_bytes()))
        self.assertEqual(self.command("ingest", self.db, zipped)["inserted"], 5)
        self.assertEqual(self.command("ingest", self.db, source)["duplicates"], 5)
        self.assertEqual(len(self.findings()), 2)

    def test_damaged_gzip_returns_input_error_and_preserves_case(self):
        self.command("ingest", self.db, EXAMPLES / "review.json")
        payload = bytearray(gzip.compress(b'{"Records":[]}', mtime=0))
        # gzip.compress writes a ten-byte header before the first DEFLATE block.
        payload[10] |= 0b00000110
        damaged = self.work / "damaged.json.gz"
        damaged.write_bytes(payload)
        self.command("ingest", self.db, damaged, status=2)
        self.assertEqual(len(self.findings()), 2)

    def test_invalid_second_file_rolls_back_entire_import(self):
        self.command("ingest", self.db, EXAMPLES / "clean.json")
        invalid = self.work / "cut-short.json"
        invalid.write_text('{"Records": [', encoding="utf-8")
        self.command("ingest", self.db, EXAMPLES / "review.json", invalid, status=2)
        self.assertEqual(self.findings(), [])
        self.assertEqual(self.command("ingest", self.db, EXAMPLES / "review.json")["inserted"], 5)
        self.assertEqual(self.command("ingest", self.db, EXAMPLES / "clean.json")["duplicates"], 20)

    def test_conflicting_uuid_keeps_original_and_rolls_back_earlier_rows(self):
        benign = load_example("clean.json")["Records"][0]
        seed = self.records_file("first.json", benign)
        self.command("ingest", self.db, seed)
        benign["additionalEventData"]["MFAUsed"] = "No"
        conflict = self.records_file("conflict.json", benign)
        self.command("ingest", self.db, EXAMPLES / "review.json", conflict, status=2)
        self.assertEqual(self.findings(), [])
        self.assertEqual(self.command("ingest", self.db, seed)["duplicates"], 1)
        self.assertEqual(self.command("ingest", self.db, EXAMPLES / "review.json")["inserted"], 5)

    def test_reordered_records_with_equivalent_offsets_produce_same_case(self):
        self.command("ingest", self.db, EXAMPLES / "review.json")
        reference = self.findings()
        records = load_example("review.json")["Records"]
        for i, record in enumerate(records):
            offset = timezone(timedelta(hours=-5 if i % 2 else 4))
            utc = datetime.fromisoformat(record["eventTime"].replace("Z", "+00:00"))
            record["eventTime"] = utc.astimezone(offset).isoformat()
        transformed = self.records_file("offsets.json", *reversed(records))
        other_db = self.work / "offsets.sqlite"
        self.command("ingest", other_db, transformed)
        self.assertEqual(self.findings(other_db), reference)

    def test_unlabelled_findings_count_as_false_positives(self):
        shutil.copyfile(EXAMPLES / "review.json", self.work / "review.json")
        labels = self.write("labels.json", {"cases": [{"file": "review.json", "expected": []}]})
        totals = self.command("evaluate", "--manifest", labels, status=1)["totals"]
        self.assertEqual((totals["tp"], totals["fp"], totals["fn"]), (0, 2, 0))

    def test_missing_finding_counts_as_false_negative(self):
        shutil.copyfile(EXAMPLES / "empty.json", self.work / "empty.json")
        expected = load_example("labels.json")["cases"][0]["expected"][:1]
        labels = self.write("labels.json", {"cases": [{"file": "empty.json", "expected": expected}]})
        totals = self.command("evaluate", "--manifest", labels, status=1)["totals"]
        self.assertEqual((totals["tp"], totals["fp"], totals["fn"]), (0, 0, 1))

    def test_finding_with_wrong_evidence_is_both_spurious_and_missing(self):
        shutil.copyfile(EXAMPLES / "review.json", self.work / "review.json")
        case = load_example("labels.json")["cases"][0]
        retry = next(e for e in case["expected"] if e["rule"] == "IAM_POLICY_RETRY")
        retry["event_ids"].append("ac4b1e21-43a7-4d90-99d8-000000000105")
        labels = self.write("labels.json", {"cases": [case]})
        totals = self.command("evaluate", "--manifest", labels, status=1)["totals"]
        self.assertEqual((totals["tp"], totals["fp"], totals["fn"]), (1, 1, 1))

    def test_missing_fixture_is_an_input_error(self):
        manifest = self.write("labels.json", {"cases": [{"file": "absent.json", "expected": []}]})
        self.command("evaluate", "--manifest", manifest, status=2)


if __name__ == "__main__":
    unittest.main()
