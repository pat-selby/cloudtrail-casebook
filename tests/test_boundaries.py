"""Boundary tests for evidence quality, identity scope, and concurrent ingest."""
import gzip
import json
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from threading import Barrier
from unittest.mock import patch
from uuid import UUID

from casebook.events import CaseError, canonical, read_document, utc_time
from casebook.rules import findings, timeline
from casebook.store import database, ingest

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
ACTOR = "000000000001"


def policy_event(number, instant, *, failure=False, key="EXAMPLE-SESSION-A", actor_account=ACTOR):
    item = {
        "eventID": str(UUID(int=number)), "eventTime": instant,
        "eventSource": "iam.amazonaws.com", "eventName": "AttachUserPolicy",
        "recipientAccountId": ACTOR, "userIdentity": {
            "accountId": actor_account, "type": "AssumedRole", "principalId": "demo:review-session",
        },
        "requestParameters": {"userName": "example", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
    }
    if key is not None:
        item["userIdentity"]["accessKeyId"] = key
    if failure:
        item["errorCode"] = "AccessDenied"
    return item


T0 = "2025-01-08T10:00:00Z"
T1 = "2025-01-08T10:01:00Z"
T2 = "2025-01-08T10:02:00Z"


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)

    def export(self, events):
        path = self.work / "records.json"
        path.write_text(json.dumps({"Records": events}), encoding="utf-8")
        return path

    def analyze(self, events):
        with database(writable=True) as db:
            ingest(db, [self.export(events)])
            return findings(db)

    def test_scoped_assumed_role_sessions(self):
        first = policy_event(1, T0, failure=True)
        for changed in ({"key": "EXAMPLE-SESSION-B"}, {"actor_account": "000000000002"}, {"key": None}):
            with self.subTest(changed=changed):
                second = policy_event(2, T1, failure=True, **changed)
                self.assertEqual(self.analyze([first, second, policy_event(3, T2)]), [])
        result = self.analyze([first, policy_event(2, T1, failure=True), policy_event(3, T2)])
        self.assertEqual(result[0]["event_ids"], [str(UUID(int=i)) for i in (1, 2, 3)])

    def test_tied_denial_cannot_establish_sequence(self):
        rows = [policy_event(1, T0, failure=True), policy_event(2, T1, failure=True),
                policy_event(3, T1), policy_event(4, T2)]
        self.assertEqual(self.analyze(rows), [])

    def test_tied_successes_create_one_deterministic_finding(self):
        rows = [policy_event(1, T0, failure=True), policy_event(2, T1, failure=True),
                policy_event(4, T2), policy_event(3, T2)]
        with database(writable=True) as db:
            ingest(db, [self.export(rows)])
            found = findings(db)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0]["event_ids"][-1], str(UUID(int=3)))
            self.assertEqual(timeline(db, found[0]["id"])["finding"], found[0])
            duplicate_anchor = found[0]["id"].replace(str(UUID(int=3)), str(UUID(int=4)))
            with self.assertRaises(CaseError):
                timeline(db, duplicate_anchor)

    def test_window_expires_at_one_microsecond_past_boundary(self):
        outcome = self.analyze([policy_event(1, T0, failure=True), policy_event(2, T1, failure=True),
                                policy_event(3, "2025-01-08T10:15:00.000001Z")])
        self.assertEqual(outcome, [])

    def test_partial_or_unrelated_errors_cannot_close_pattern(self):
        first = policy_event(1, T0, failure=True)
        second = policy_event(2, T1, failure=True)
        end = policy_event(3, T2)
        end["errorMessage"] = "Synthetic failure without a code"
        self.assertEqual(self.analyze([first, second, end]), [])
        second["errorCode"] = "ThrottlingException"
        self.assertEqual(self.analyze([first, second, policy_event(3, T2)]), [])

    def test_repeated_event_is_scoped_to_recipient_and_canonical_object(self):
        a = policy_event(1, T0)
        b = dict(a, recipientAccountId="000000000002")
        with database(writable=True) as db:
            count = ingest(db, [self.export([a, b, dict(reversed(list(a.items())))])])
            self.assertEqual(count, {"inserted": 2, "duplicates": 1, "skipped": 0})

    def test_projection_keeps_record_hash_and_omits_credential_fields(self):
        rows = [policy_event(1, T0, failure=True), policy_event(2, T1, failure=True), policy_event(3, T2)]
        rows[2]["requestParameters"]["extraField"] = "synthetic-unused-value"
        with database(writable=True) as db:
            ingest(db, [self.export(rows)])
            trace = timeline(db, findings(db)[0]["id"])
            self.assertEqual(trace["events"][-1]["record_sha256"], sha256(canonical(rows[-1]).encode()).hexdigest())
            for stored in db.execute("SELECT * FROM events"):
                self.assertNotIn("synthetic-unused-value", repr(tuple(stored)))
                self.assertNotIn("EXAMPLE-SESSION-A", repr(tuple(stored)))

    def test_nonmanagement_rows_skipped_and_conflicting_flags_rejected(self):
        with database(writable=True) as db:
            rows = [dict(policy_event(1, T0), eventCategory="Data", managementEvent=False),
                    dict(policy_event(2, T1), managementEvent=False)]
            self.assertEqual(ingest(db, [self.export(rows)])["skipped"], 2)
            with self.assertRaises(CaseError):
                ingest(db, [self.export([dict(policy_event(3, T2), eventCategory="Data", managementEvent=True)])])

    def test_rejects_invalid_times_and_missing_offsets(self):
        invalid = ("2025-01-02T12:00:00", "2025-02-30T00:00:00Z",
                   "2025-01-01T00:00:00.1234567Z", "2025-01-01T00:00:00+02:99")
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(CaseError):
                utc_time(value)
        self.assertEqual(utc_time("2025-01-01T01:30:00+02:00"), "2024-12-31T23:30:00.000000Z")

    def test_input_size_limit_applies_to_decompressed_content(self):
        path = self.work / "bounded.json.gz"
        path.write_bytes(gzip.compress(b" " * 1024 + b"{}"))
        with patch("casebook.events.MAX_BYTES", 1024), self.assertRaisesRegex(CaseError, "limit"):
            read_document(path)

    def test_duplicate_properties_and_nan_rejected(self):
        tmp = self.work / "invalid.json"
        for body in ('{"Records":[],"Records":[]}', '{"Records":[],"x":NaN}'):
            with self.subTest(body=body), self.assertRaises(CaseError):
                tmp.write_text(body, encoding="utf-8")
                read_document(tmp)

    def test_foreign_sqlite_database_is_preserved(self):
        path = self.work / "elsewhere.sqlite"
        db = sqlite3.connect(path)
        try:
            db.execute("CREATE TABLE existing (id INTEGER)")
            db.execute("INSERT INTO existing VALUES (7)")
            db.commit()
            with database(path, writable=True) as case, self.assertRaises(CaseError):
                ingest(case, [EXAMPLES / "review.json"])
            self.assertEqual(db.execute("SELECT * FROM existing").fetchall(), [(7,)])
            self.assertEqual(db.execute("SELECT COUNT(*) FROM sqlite_schema").fetchone()[0], 1)
        finally:
            db.close()

    def test_concurrent_replays_commit_once(self):
        path = self.work / "parallel.sqlite"
        ready = Barrier(2)
        def add_export(_):
            with database(path, writable=True) as db:
                ready.wait(timeout=5)
                return ingest(db, [EXAMPLES / "review.json"])
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(add_export, range(2)))
        self.assertEqual(sorted(result["inserted"] for result in results), [0, 5])
        self.assertEqual(sorted(result["duplicates"] for result in results), [0, 5])
        with database(path) as db:
            self.assertEqual(len(findings(db)), 2)


if __name__ == "__main__":
    unittest.main()
