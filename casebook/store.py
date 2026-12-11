"""Local SQLite evidence store. One ingest invocation is one transaction."""
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from .events import CaseError, records

APP_ID = 0x43415345
VERSION = 1
SCHEMA = """
    CREATE TABLE events (
        account TEXT NOT NULL, event_id TEXT NOT NULL, time TEXT NOT NULL,
        source TEXT NOT NULL, name TEXT NOT NULL, actor_type TEXT, actor_account TEXT,
        actor_id TEXT, error TEXT, region TEXT, source_address TEXT, console_result TEXT,
        mfa TEXT, target TEXT, policy TEXT, policy_key TEXT, digest TEXT NOT NULL,
        PRIMARY KEY (account, event_id)
    ) WITHOUT ROWID
"""
INSERT = """
    INSERT INTO events VALUES (
        :account, :event_id, :time, :source, :name, :actor_type, :actor_account,
        :actor_id, :error, :region, :source_address, :console_result, :mfa,
        :target, :policy, :policy_key, :digest
    ) ON CONFLICT(account, event_id) DO NOTHING
"""


@contextmanager
def database(path=None, *, writable=False):
    if path is None:
        name = ":memory:"
    else:
        mode = "rwc" if writable else "ro"
        name = Path(path).resolve().as_uri() + "?mode=" + mode
    with closing(sqlite3.connect(name, uri=True, isolation_level=None, timeout=10)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA trusted_schema = OFF")
        if not writable:
            # A report and all of its evidence use the same snapshot.
            db.execute("BEGIN")
            check_schema(db, create=False)
        yield db


def check_schema(db, *, create):
    app_id = db.execute("PRAGMA application_id").fetchone()[0]
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if app_id == APP_ID and version == VERSION:
        return
    if (create and not app_id and not version
            and not db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone()):
        db.execute(SCHEMA)
        db.execute("CREATE INDEX event_order ON events(time, account, event_id)")
        db.execute("CREATE INDEX policy_order ON events(policy_key, time, event_id) WHERE policy_key IS NOT NULL")
        db.execute("CREATE INDEX event_action ON events(source, name)")
        db.execute(f"PRAGMA application_id = {APP_ID}")
        db.execute(f"PRAGMA user_version = {VERSION}")
        return
    raise CaseError("database is not a supported Casebook evidence store")


def ingest(db, paths):
    counts = {"inserted": 0, "duplicates": 0, "skipped": 0}
    db.execute("BEGIN IMMEDIATE")
    try:
        check_schema(db, create=True)
        for path in paths:
            for row in records(Path(path)):
                if row is None:
                    counts["skipped"] += 1
                    continue
                if db.execute(INSERT, row).rowcount == 1:
                    counts["inserted"] += 1
                    continue
                digest = db.execute(
                    "SELECT digest FROM events WHERE account=:account AND event_id=:event_id", row
                ).fetchone()[0]
                if digest != row["digest"]:
                    raise CaseError(f"{Path(path).name}: conflicting payload for {row['account']}/{row['event_id']}")
                counts["duplicates"] += 1
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.rollback()
        raise
    return counts
