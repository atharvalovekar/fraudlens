"""Combine rules, link, UPI, register and model signals into one risk score with reasons."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .model import TextModel
from .registry import Registry
from .rules import match_rules
from .upi import check_handle, find_upi_handles
from .urls import check_url, find_urls

SEBI_CHECK_NOTE = "Before paying, confirm any UPI handle or bank account on SEBI Check (on SEBI's investor website)."


@dataclass
class Reason:
    kind: str
    weight: float
    text: str
    evidence: str = ""


@dataclass
class Verdict:
    score: int                    # 0-100
    level: str                    # low / medium / high
    reasons: list[Reason] = field(default_factory=list)
    reassurances: list[str] = field(default_factory=list)
    model_probability: float | None = None
    next_steps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["reasons"] = [asdict(r) for r in self.reasons]
        return d


def _noisy_or(weights: list[float]) -> float:
    p = 1.0
    for w in weights:
        p *= (1.0 - max(0.0, min(1.0, w)))
    return 1.0 - p


class Analyzer:
    def __init__(self, registry: Registry | None = None, model: TextModel | None = None, model_weight: float = 0.6):
        self.registry = registry or Registry.from_csv()
        self.model = model or TextModel.load()
        self.model_weight = model_weight

    def analyze(self, text: str, claimed_name: str | None = None) -> Verdict:
        reasons: list[Reason] = []
        reassure: list[str] = []

        for h in match_rules(text):
            reasons.append(Reason(h.rule_id, h.weight, h.reason, h.evidence))

        for u in find_urls(text):
            f = check_url(u)
            if f.flags == ("known_broker_domain",):
                reassure.append(f"{f.host} is the official domain of a known broker or exchange.")
            elif f.weight > 0:
                pretty = ", ".join(x.replace("lookalike_of:", "looks like ").replace("_", " ") for x in f.flags)
                reasons.append(Reason("link", f.weight, f"Suspicious link ({pretty}).", f.host))

        for handle in find_upi_handles(text):
            uf = check_handle(handle)
            if uf.looks_registered_format:
                reassure.append(uf.reason)
            else:
                reasons.append(Reason("upi_handle", 0.5, uf.reason, handle))

        for rf in self.registry.check_reg_numbers(text):
            if rf.match:
                reassure.append(rf.note)
            else:
                reasons.append(Reason("fake_registration", 0.7, rf.note, rf.query))

        if claimed_name:
            rf = self.registry.lookup_name(claimed_name)
            if rf.match:
                reassure.append(rf.note)
            else:
                reasons.append(Reason("unregistered_entity", 0.5, rf.note, claimed_name))

        rule_p = _noisy_or([r.weight for r in reasons])
        mp = self.model.prob(text)
        if mp is None:
            p = rule_p
        else:
            p = (1 - self.model_weight) * rule_p + self.model_weight * mp
            if rule_p >= 0.85:          # strong rule evidence is never diluted below "high"
                p = max(p, 0.7)
        score = round(100 * p)
        level = "high" if score >= 60 else "medium" if score >= 30 else "low"

        steps = []
        if level != "low":
            steps.append("Do not pay or share OTPs, PAN or bank details yet.")
            steps.append(SEBI_CHECK_NOTE)
            steps.append("If you've already paid, call 1930 or report at the National Cyber Crime Reporting Portal (cybercrime.gov.in).")
        else:
            steps.append("No strong warning signs found. Still confirm the adviser's registration before paying.")
        reasons.sort(key=lambda r: -r.weight)
        return Verdict(score, level, reasons, reassure, None if mp is None else round(mp, 3), steps)
