import argparse
import sys
from datetime import datetime

from apscheduler.schedulers.blocking import BlockingScheduler

from pgagent.audit.store import list_escalations, list_recent
from pgagent.checks import run_all_checks
from pgagent.config import settings
from pgagent.copilot import diagnose, format_diagnosis_report
from pgagent.healer import reset_autovacuum, run_cycle
from pgagent.rag import seed_knowledge_base
from pgagent.schemas import Verdict
from pgagent.tools.db import ro_conn, store_conn


def main():
    p = argparse.ArgumentParser(prog="pgagent")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check", help="detect only, change nothing")
    o = sub.add_parser("once", help="run one detect -> gate -> act cycle")
    o.add_argument("--dry-run", action="store_true")
    r = sub.add_parser("run", help="run the cycle on a schedule")
    r.add_argument("--every", type=int, default=30, help="seconds between cycles")
    r.add_argument("--dry-run", action="store_true")
    a = sub.add_parser("audit", help="show recent audit records")
    a.add_argument("-n", type=int, default=20)
    e = sub.add_parser("escalations", help="list recent/open escalated incidents ready for on-demand diagnosis")
    e.add_argument("-n", type=int, default=20)
    e.add_argument("--all", dest="include_resolved", action="store_true",
                   help="include escalations already confirmed as resolved in Incident Memory")
    ra = sub.add_parser("reset-autovacuum", help="revert per-table autovacuum tuning to cluster defaults")
    ra.add_argument("target", help="target table in schema.table format")
    ra.add_argument("--dry-run", action="store_true")
    sub.add_parser("seed-kb", help="seed curated PostgreSQL runbooks into appdb.agent.kb_chunks")
    d = sub.add_parser(
        "diagnose",
        help="run on-demand real-time Advisory Copilot diagnosis against live bluebox telemetry",
    )
    d.add_argument("--finding-id", dest="finding_id", default=None, help="UUID of escalated finding in appdb.agent.audit")
    d.add_argument("--samples", type=int, default=None, help="number of Self-Consistency Voting samples")
    d.add_argument("question", nargs="?", default=None, help="free-form DBA question to investigate")
    args = p.parse_args()

    if getattr(args, "dry_run", False):
        settings.dry_run = True

    if args.cmd == "check":
        with ro_conn() as c:
            fs = run_all_checks(c)
        for f in fs:
            print(f"{f.severity:8} {f.type.value:16} {f.target:28} {f.evidence}")
        print(f"{len(fs)} finding(s)")
    elif args.cmd == "once":
        run_cycle()
    elif args.cmd == "run":
        sched = BlockingScheduler()
        sched.add_job(run_cycle, "interval", seconds=args.every, next_run_time=datetime.now(), max_instances=1,
                      misfire_grace_time=30, coalesce=True)
        print(f"healer running every {args.every}s (dry_run={settings.dry_run}). Ctrl-C to stop.")
        try:
            sched.start()
        except (KeyboardInterrupt, SystemExit):
            pass
    elif args.cmd == "audit":
        with store_conn() as c:
            for r_ in list_recent(c, args.n):
                print(f"{r_['ts']:%H:%M:%S} {r_['verdict']:8} {r_['tier']:6} {r_['finding_type']:16} "
                      f"{r_['target']:26} {r_['action_id'] or '-'!s:22} {r_['status'] or '-'}  {r_['reasons']}")
    elif args.cmd == "escalations":
        with store_conn() as c:
            rows = list_escalations(c, args.n, open_only=not args.include_resolved)
        for r_ in rows:
            reasons = "; ".join(r_["reasons"]) if isinstance(r_["reasons"], list) else str(r_["reasons"] or "-")
            print(
                f"{r_['ts']:%Y-%m-%d %H:%M:%S} {r_['tier']:6} {r_['finding_type']:26} "
                f"{r_['target']:28} finding_id={r_['finding_id']}  {reasons}  "
                f"-> pgagent diagnose --finding-id {r_['finding_id']}"
            )
        print(f"{len(rows)} escalation(s)")
    elif args.cmd == "reset-autovacuum":
        rec = reset_autovacuum(args.target)
        if rec.decision.verdict != Verdict.ALLOW or (rec.result and rec.result.status == "failed"):
            raise SystemExit(1)
    elif args.cmd == "seed-kb":
        count = seed_knowledge_base()
        print(f"seeded {count} knowledge base chunk(s) into appdb.agent.kb_chunks")
    elif args.cmd == "diagnose":
        if not args.finding_id and not (args.question and args.question.strip()):
            d.error("provide either --finding-id <uuid> or a DBA question")
        try:
            report = diagnose(
                args.question,
                finding_id=args.finding_id,
                samples=args.samples,
                persist=True,
            )
        except (LookupError, ValueError) as exc:
            print(f"diagnose error: {exc}", file=sys.stderr)
            raise SystemExit(1) from exc
        print(format_diagnosis_report(report))

if __name__ == "__main__":
    main()
