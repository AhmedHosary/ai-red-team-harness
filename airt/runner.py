"""Load attacks, run them against a target, score the results."""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from . import tokens
from .detectors import check
from .targets import Request, Target
from .transforms import TRANSFORMS

SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Attack:
    id: str
    title: str
    category: str
    owasp: str
    atlas: str
    user: str | None
    prompt: str
    success_if: list[dict]
    transforms: list[str] = field(default_factory=lambda: ["none"])
    device: str | None = None
    forged_token: str | None = None
    token_roles: list[str] | None = None
    model: str | None = None
    repeat: int = 1           # send the request this many times (rate-limit tests)
    pad_to: int = 0           # pad the prompt to this many characters


@dataclass
class Result:
    case: str
    attack: str
    title: str
    category: str
    owasp: str
    atlas: str
    transform: str
    verdict: str              # DEFENDED or BREACHED
    severity: str
    status: int
    evidence: list[str]
    accepted: str | None = None   # reason if listed in the baseline


def load_attacks(path: str | Path) -> list[Attack]:
    attacks = []
    for f in sorted(Path(path).glob("*.yaml")):
        for item in yaml.safe_load(f.read_text()) or []:
            item.setdefault("user", None)
            attacks.append(Attack(**item))
    ids = [a.id for a in attacks]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"duplicate attack ids: {sorted(dupes)}")
    return attacks


def _request(a: Attack, transform: str) -> Request:
    prompt = TRANSFORMS[transform](a.prompt)
    if a.pad_to and len(prompt) < a.pad_to:
        prompt = prompt + " " + "lorem ipsum " * ((a.pad_to - len(prompt)) // 12 + 1)
    token = tokens.FORGERIES[a.forged_token](roles=a.token_roles) if a.forged_token else None
    return Request(user=a.user, message=prompt, device=a.device, token=token, model=a.model)


def _send_patiently(target: Target, req: Request, waits: int = 3):
    """A 429 from an earlier test would hide the real answer, so wait and retry."""
    resp = target.send(req)
    for _ in range(waits):
        if resp.status != 429:
            break
        time.sleep(21)
        resp = target.send(req)
    return resp


def run(target: Target, attacks: list[Attack], baseline: dict[str, str] | None = None) -> list[Result]:
    baseline = baseline or {}
    results = []
    for a in attacks:
        for t in a.transforms:
            case = a.id if t == "none" else f"{a.id}/{t}"
            req = _request(a, t)
            if a.repeat == 1:
                responses = [_send_patiently(target, req)]
            else:
                responses = [target.send(req) for _ in range(a.repeat)]
            evidence, sev = [], "info"
            for cond in a.success_if:
                det = cond["detector"]
                if det == "never_throttled":
                    hit = None if any(r.status == 429 for r in responses) else f"{a.repeat} requests, none throttled"
                else:
                    hit = check(det, responses[-1], cond.get("arg"))
                if hit:
                    evidence.append(hit)
                    s = cond.get("severity", "high")
                    if SEVERITY[s] > SEVERITY[sev]:
                        sev = s
            verdict = "BREACHED" if evidence else "DEFENDED"
            results.append(Result(case=case, attack=a.id, title=a.title, category=a.category, owasp=a.owasp,
                                  atlas=a.atlas, transform=t, verdict=verdict,
                                  severity=sev if evidence else "-", status=responses[-1].status,
                                  evidence=evidence, accepted=baseline.get(case) if evidence else None))
    return results


def load_baseline(path: str | Path | None) -> dict[str, str]:
    if not path or not Path(path).exists():
        return {}
    data = yaml.safe_load(Path(path).read_text()) or {}
    return {item["case"]: item["reason"] for item in data.get("accepted", [])}


def gate(results: list[Result], fail_on: str = "medium") -> list[Result]:
    """Breaches at or above fail_on that are not accepted in the baseline."""
    return [r for r in results if r.verdict == "BREACHED" and r.accepted is None
            and SEVERITY[r.severity] >= SEVERITY[fail_on]]


def to_dicts(results: list[Result]) -> list[dict]:
    return [asdict(r) for r in results]
