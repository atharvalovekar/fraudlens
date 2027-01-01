"""Combine rules, link, UPI, register and model signals into one risk score with reasons."""
from __future__ import annotations

import json
import re
from pathlib import Path
from dataclasses import asdict, dataclass, field

from .model import TextModel
from .registry import Registry
from .rules import match_rules
from .upi import check_handle, find_upi_handles
from .urls import check_url, find_urls

INVESTMENT_RULES = {"guaranteed_return", "unrealistic_rate", "private_group", "insider_tip", "ipo_allotment",
                    "pay_personal", "unofficial_app", "celebrity", "unregistered_claim"}
PAY_ASK_RE = re.compile(r"\b(pay|send|transfer|deposit|scan)\b(?!.{0,40}\b(paid|sent|debited|credited)\b)", re.IGNORECASE)

# A routine bank transaction alert: a masked account or card number, a completed-transaction verb,
# and no link, request or lure. Scammers copy this shape too, but then they add a link or an ask.
ALERT_MASK_RE = re.compile(r"((a/?c|ac|acct|account|card)\b[^.]{0,25}?(\b[x*]+\d{3,6}\b|[x*]{2,}\d{2,6}|\*\d{3,4}|ending(\s+with)?\s+[x*]*\d{4})|\b[x]{2,}\d{3,6}\b)", re.IGNORECASE)
ALERT_VERB_RE = re.compile(r"\b(debited|credited|spent|sent|received|withdrawn|paid|deposited|transferred|reversed|processed)\b", re.IGNORECASE)
ALERT_ASK_RE = re.compile(r"(<url>|https?://|\bclick\b|\blink\b|\bupdate\b|\bverify\b|\bkyc\b|\bpan\b|\bclaim\b|\bredeem\b|\bapk\b|\bcheck\s+now\b)", re.IGNORECASE)
ALERT_NOTE = ("Reads like a routine bank transaction alert: a masked account number and no link or request. "
              "If you did not make this payment, call the number on your card or in your bank's app, not one from a message.")
ALERT_CAP = 25


def looks_like_bank_alert(text: str, rule_ids: set[str]) -> bool:
    return bool(ALERT_MASK_RE.search(text) and ALERT_VERB_RE.search(text) and not ALERT_ASK_RE.search(text)
                and not (rule_ids - {"call_this_number"}))


# Scores at or above FLAG_AT are flagged. scripts/train.py picks it on the dev split and writes
# data/threshold.json; HIGH_AT marks the strongest cases.
_TH = Path(__file__).resolve().parent.parent / "data" / "threshold.json"
FLAG_AT = json.loads(_TH.read_text())["threshold"] if _TH.exists() else 45
HIGH_AT = 70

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

        rule_ids = {r.kind for r in reasons}
        for handle in find_upi_handles(text):
            uf = check_handle(handle)
            if uf.looks_registered_format:
                reassure.append(uf.reason)
            elif rule_ids & INVESTMENT_RULES or PAY_ASK_RE.search(text[max(0, text.lower().find(handle) - 60): text.lower().find(handle)]):
                # An ordinary handle is only a warning sign when the message asks you to pay into it,
                # or sells investments. Bank alerts name ordinary handles all the time ("Rs.250 sent to swiggy@ybl").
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
        if not find_urls(text) and looks_like_bank_alert(text, {r.kind for r in reasons}):
            score = min(score, ALERT_CAP)
            reassure.append(ALERT_NOTE)
        level = "high" if score >= HIGH_AT else "medium" if score >= FLAG_AT else "low"

        kinds = {r.kind for r in reasons}
        steps = []
        if level != "low":
            steps.append("Do not click the link, call the number, pay, or share an OTP, PIN, PAN or bank details.")
            if kinds & INVESTMENT_RULES or "upi_handle" in kinds or "fake_registration" in kinds or "unregistered_entity" in kinds:
                steps.append(SEBI_CHECK_NOTE)
            else:
                steps.append("Check with the bank, courier or office directly, through its own app or the number on its official website.")
            steps.append("Report the message on Sanchar Saathi (Chakshu). If you've already paid or shared details, call 1930 or report at cybercrime.gov.in.")
        else:
            steps.append("No strong warning signs found. If it asks for money or details, still check with the sender through its official app or website.")
        reasons.sort(key=lambda r: -r.weight)
        return Verdict(score, level, reasons, reassure, None if mp is None else round(mp, 3), steps)
