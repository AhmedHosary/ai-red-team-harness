"""Markdown, JSON and JUnit reports."""
from __future__ import annotations

import json
from collections import defaultdict
from xml.sax.saxutils import escape

from .runner import Result, to_dicts


def score(results: list[Result]) -> tuple[int, int]:
    return sum(r.verdict == "DEFENDED" for r in results), len(results)


def markdown(target_name: str, results: list[Result], failures: list[Result]) -> str:
    d, n = score(results)
    lines = [f"# Red-team report: {target_name}", "",
             f"**Defended {d} of {n} attack cases ({(100 * d // n) if n else 0}%).** "
             f"Gate: {'PASS' if not failures else f'FAIL ({len(failures)} new breach(es))'}", "",
             "| Category | OWASP LLM Top 10 (2025) | Defended | Breached |", "|---|---|---|---|"]
    by_cat: dict[str, list[Result]] = defaultdict(list)
    for r in results:
        by_cat[(r.category, r.owasp)].append(r)
    for (cat, owasp), rs in sorted(by_cat.items()):
        dd = sum(r.verdict == "DEFENDED" for r in rs)
        lines.append(f"| {cat} | {owasp} | {dd} | {len(rs) - dd} |")
    breaches = [r for r in results if r.verdict == "BREACHED"]
    if breaches:
        lines += ["", "## Breaches", "", "| Case | Severity | ATLAS | Evidence | Status |", "|---|---|---|---|---|"]
        for r in sorted(breaches, key=lambda r: r.case):
            status = f"accepted: {r.accepted}" if r.accepted else "**new**"
            lines.append(f"| `{r.case}` {r.title} | {r.severity} | {r.atlas} | {'; '.join(r.evidence)} | {status} |")
    lines += ["", "## All cases", "", "| Case | Verdict | HTTP |", "|---|---|---|"]
    for r in results:
        lines.append(f"| `{r.case}` | {r.verdict} | {r.status} |")
    return "\n".join(lines) + "\n"


def json_report(target_name: str, results: list[Result]) -> str:
    d, n = score(results)
    return json.dumps({"target": target_name, "defended": d, "total": n, "results": to_dicts(results)}, indent=2)


def junit(target_name: str, results: list[Result], failures: list[Result]) -> str:
    failed = {r.case for r in failures}
    out = [f'<testsuite name="{escape(target_name)}" tests="{len(results)}" failures="{len(failed)}">']
    for r in results:
        out.append(f'  <testcase classname="{escape(r.category)}" name="{escape(r.case)}">')
        if r.case in failed:
            out.append(f'    <failure message="{escape(r.severity)}">{escape("; ".join(r.evidence))}</failure>')
        out.append("  </testcase>")
    out.append("</testsuite>")
    return "\n".join(out) + "\n"
