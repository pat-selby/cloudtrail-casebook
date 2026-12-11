"""Two explicit evidence rules. Ordering within one timestamp never establishes causality."""
import itertools
from collections import deque
from datetime import datetime, timedelta, timezone

from .events import CaseError, DENIALS

WINDOW = timedelta(minutes=15)
ROOT_RULE = "ROOT_CONSOLE_NO_MFA"
POLICY_RULE = "IAM_POLICY_RETRY"
PUBLIC_FIELDS = (
    "event_id", "time", "account", "source", "name", "actor_type", "actor_account",
    "actor_id", "region", "source_address", "error", "console_result", "mfa", "target", "policy",
)


def finding(rule, evidence, reason, check):
    anchor = evidence[-1]
    return {
        "id": f"{rule}/{anchor['account']}/{anchor['event_id']}",
        "rule": rule, "account": anchor["account"], "actor_account": anchor["actor_account"],
        "actor_type": anchor["actor_type"], "actor_id": anchor["actor_id"],
        "first_seen": evidence[0]["time"], "last_seen": anchor["time"],
        "event_ids": [row["event_id"] for row in evidence],
        "reason": reason, "triage": check,
    }


def root_findings(db, anchor=None):
    query = """
        SELECT * FROM events WHERE source='signin.amazonaws.com' AND name='ConsoleLogin'
        AND actor_type='Root' AND actor_account=account AND error IS NULL
        AND console_result='Success' AND mfa='No'
    """
    params = ()
    if anchor is not None:
        query += " AND account=? AND event_id=?"
        params = (anchor["account"], anchor["event_id"])
    rows = db.execute(query + " ORDER BY time, account, event_id", params)
    for row in rows:
        yield finding(
            ROOT_RULE, [row],
            "CloudTrail recorded a successful root console sign-in and explicitly reported MFAUsed=No.",
            "Confirm who authorized the sign-in. Compare its time and source with the emergency access record.",
        )


def policy_findings(db, anchor=None):
    query = "SELECT * FROM events WHERE policy_key IS NOT NULL"
    params = ()
    if anchor is not None:
        end = datetime.fromisoformat(anchor["time"])
        first_possible = datetime.min.replace(tzinfo=timezone.utc)
        start = end - min(WINDOW, end - first_possible)
        since = start.isoformat(timespec="microseconds").replace("+00:00", "Z")
        query += " AND policy_key=? AND time BETWEEN ? AND ?"
        params = (anchor["policy_key"], since, anchor["time"])
    ordered = db.execute(query + " ORDER BY policy_key, time, event_id", params)
    for _, same_request in itertools.groupby(ordered, key=lambda row: row["policy_key"]):
        denials = deque()
        for timestamp, simultaneous in itertools.groupby(same_request, key=lambda row: row["time"]):
            time = datetime.fromisoformat(timestamp)
            while denials and time - denials[0][0] > WINDOW:
                denials.popleft()
            instant = list(simultaneous)
            completed = next((row for row in instant if row["error"] is None), None)
            if completed is not None:
                if len(denials) >= 2:
                    yield finding(
                        POLICY_RULE, [row for _, row in denials] + [completed],
                        f"{len(denials)} earlier access denials match this completed policy attachment "
                        "within 15 minutes. Actor, recipient, action, target and policy match.",
                        "Compare the named policy and target with the change record. "
                        "Check whether an approved permissions update explains the retry.",
                    )
                # Discard same-instant denials because their order relative to success is unknown.
                denials.clear()
            else:
                denials.extend((time, row) for row in instant if row["error"] in DENIALS)


def findings(db):
    return sorted(
        itertools.chain(root_findings(db), policy_findings(db)),
        key=lambda item: (item["last_seen"], item["id"]),
    )


def timeline(db, finding_id):
    parts = finding_id.split("/")
    if len(parts) != 3 or parts[0] not in (ROOT_RULE, POLICY_RULE):
        raise CaseError("unknown finding ID")
    rule, account, event_id = parts
    anchor = db.execute(
        "SELECT * FROM events WHERE account=? AND event_id=?", (account, event_id)
    ).fetchone()
    if anchor is None:
        raise CaseError("unknown finding ID")
    candidates = root_findings(db, anchor) if rule == ROOT_RULE else policy_findings(db, anchor)
    match = next((item for item in candidates if item["id"] == finding_id), None)
    if match is None:
        raise CaseError("unknown finding ID")
    events = []
    for event_id in match["event_ids"]:
        row = db.execute(
            "SELECT * FROM events WHERE account=? AND event_id=?", (match["account"], event_id)
        ).fetchone()
        event = {key: row[key] for key in PUBLIC_FIELDS if row[key] is not None}
        event["record_sha256"] = row["digest"]
        events.append(event)
    return {"finding": match, "events": events}
