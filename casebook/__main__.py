"""Command line entry point. Results are JSON. Errors go to stderr."""
import argparse
import json
import sqlite3
import sys
from pathlib import Path

from .evaluate import evaluate
from .events import CaseError
from .rules import findings, timeline
from .store import database, ingest


EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def parser():
    cli = argparse.ArgumentParser(prog="python -m casebook", description="Investigate local CloudTrail exports.")
    commands = cli.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="run the supplied review case in memory")
    check = commands.add_parser("evaluate", help="compare each case with independently written labels")
    check.add_argument("--manifest", type=Path, default=EXAMPLES / "labels.json")
    load = commands.add_parser("ingest", help="atomically add one or more local export files")
    load.add_argument("database")
    load.add_argument("exports", nargs="+", type=Path)
    show = commands.add_parser("findings", help="list findings in time order")
    show.add_argument("database")
    trace = commands.add_parser("timeline", help="list the evidence behind one finding")
    trace.add_argument("database")
    trace.add_argument("finding_id")
    return cli


def main():
    args = parser().parse_args()
    status = 0
    try:
        if args.command == "evaluate":
            result = evaluate(args.manifest)
            status = int(bool(result["totals"]["fp"] or result["totals"]["fn"]))
        elif args.command == "demo":
            with database(writable=True) as db:
                counts = ingest(db, [EXAMPLES / "review.json"])
                result = {"ingest": counts, "findings": findings(db)}
        elif args.command == "ingest":
            with database(args.database, writable=True) as db:
                result = ingest(db, args.exports)
        else:
            with database(args.database) as db:
                result = ({"findings": findings(db)} if args.command == "findings"
                          else timeline(db, args.finding_id))
        print(json.dumps(result, indent=2, allow_nan=False))
    except (CaseError, OSError, sqlite3.Error) as exc:
        print(f"casebook: {exc}", file=sys.stderr)
        return 2
    return status


if __name__ == "__main__":
    raise SystemExit(main())
