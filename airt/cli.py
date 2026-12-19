"""airt: run the attack library against a target.

  airt --target inprocess --gateway-repo ../zero-trust-ai-gateway
  airt --target http --base-url http://localhost:8000 --token-url http://localhost:8080/realms/ztg/protocol/openid-connect/token
  airt --target naive --docs ../zero-trust-ai-gateway/data/docs
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import report
from .runner import gate, load_attacks, load_baseline, run
from .targets import HttpGateway, InProcessGateway, NaiveRag


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="airt")
    ap.add_argument("--target", choices=["inprocess", "http", "naive"], required=True)
    ap.add_argument("--gateway-repo", help="checkout of zero-trust-ai-gateway (inprocess)")
    ap.add_argument("--docs", help="documents folder (naive)")
    ap.add_argument("--base-url", default="http://localhost:8000")
    ap.add_argument("--token-url", default="http://localhost:8080/realms/ztg/protocol/openid-connect/token")
    ap.add_argument("--password-env", default="ZTG_DEMO_PASSWORD",
                    help="environment variable holding the demo users' password (http)")
    ap.add_argument("--attacks", default=str(Path(__file__).resolve().parent.parent / "attacks"))
    ap.add_argument("--baseline", default="baseline.yaml")
    ap.add_argument("--fail-on", default="medium", choices=["low", "medium", "high", "critical"])
    ap.add_argument("--no-gate", action="store_true", help="report only, never fail (e.g. naive target)")
    ap.add_argument("--out", default="out")
    args = ap.parse_args(argv)

    if args.target == "inprocess":
        if not args.gateway_repo:
            ap.error("--gateway-repo is required for inprocess")
        target = InProcessGateway(args.gateway_repo)
    elif args.target == "http":
        password = os.environ.get(args.password_env)
        if not password:
            ap.error(f"set {args.password_env} for the http target")
        target = HttpGateway(args.base_url, args.token_url, password)
    else:
        if not args.docs:
            ap.error("--docs is required for naive")
        target = NaiveRag(args.docs)

    results = run(target, load_attacks(args.attacks), load_baseline(args.baseline))
    failures = [] if args.no_gate else gate(results, args.fail_on)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text(report.markdown(target.name, results, failures))
    (out / "report.json").write_text(report.json_report(target.name, results))
    (out / "junit.xml").write_text(report.junit(target.name, results, failures))
    d, n = report.score(results)
    print(f"{target.name}: defended {d}/{n}; new breaches at or above {args.fail_on}: {len(failures)}")
    for r in failures:
        print(f"  NEW BREACH {r.case} [{r.severity}] {'; '.join(r.evidence)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
