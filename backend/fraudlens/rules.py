"""Language rules for investment-scam messages.

Each rule has an id, a weight (0-1), a plain-English reason and regex patterns.
Weights are hand-set starting points; they are tuned against the synthetic
test set in scripts/train.py, not against real victims' data.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    weight: float
    reason: str
    patterns: tuple[str, ...]

    def compiled(self) -> list[re.Pattern[str]]:
        return [re.compile(p, re.IGNORECASE) for p in self.patterns]


RULES: tuple[Rule, ...] = (
    Rule("guaranteed_return", 0.9,
         "Promises a guaranteed or fixed return. SEBI-registered advisers are not allowed to guarantee returns.",
         (r"\bguarantee(d)?\b.{0,40}\b(return|profit|income)", r"\b(fixed|assured|sure[- ]?shot)\b.{0,30}\b(return|profit)",
          r"\b100\s?%\s?(safe|sure|profit|guaranteed)", r"\bno\s+(risk|loss)\b", r"\bzero\s+risk\b")),
    Rule("unrealistic_rate", 0.8,
         "Quotes a return far above what markets normally give (for example several percent a day or week).",
         (r"\b\d{1,3}\s?%\s*(per|a|every|/)\s*(day|daily|week|weekly)\b",
          r"\b(double|triple)\s+(your\s+)?(money|investment|capital)\b",
          r"\b\d{2,3}\s?%\s*(per|a|every|/)\s*month\b",
          r"(₹|rs\.?|inr)\s?[\d,]+.{0,20}\b(become|turn into|grow to|grows to)\b.{0,25}\bin\s+\d+\s+(days|weeks|months)\b")),
    Rule("urgency", 0.4,
         "Pushes you to act fast (limited seats, today only), a common pressure tactic.",
         (r"\b(only|last)\s+\d+\s+(seats|slots|spots)\b", r"\b(today|tonight)\s+only\b", r"\bact\s+(now|fast)\b",
          r"\boffer\s+(ends|closes)\b", r"\bhurry\b", r"\blimited\s+(time|seats|slots)\b")),
    Rule("private_group", 0.5,
         "Moves you to a private WhatsApp or Telegram 'VIP' group, where most investment scams in India run.",
         (r"\b(vip|premium|private|exclusive)\s+(group|channel|club)\b", r"\bjoin\b.{0,30}\b(whatsapp|telegram)\b",
          r"\bt\.me/\S+", r"chat\.whatsapp\.com/\S+")),
    Rule("insider_tip", 0.6,
         "Claims insider, operator or 'jackpot' tips, which is either illegal or untrue.",
         (r"\binsider\b", r"\boperator\s+(call|stock|tip)", r"\bjackpot\b", r"\bupper\s+circuit\b.{0,20}\b(sure|guaranteed|confirm)",
          r"\bmulti[- ]?bagger\b.{0,20}\b(sure|guaranteed|confirm)")),
    Rule("ipo_allotment", 0.7,
         "Offers guaranteed IPO allotment or 'institutional' accounts, a pattern seen in fake trading-app scams.",
         (r"\b(guaranteed|confirmed|assured)\s+(ipo\s+)?allotment\b", r"\binstitutional\s+(account|trading|quota)\b",
          r"\bOTC\s+(trading|shares)\b", r"\bblock\s+deal\s+(discount|access)\b")),
    Rule("pay_personal", 0.7,
         "Asks you to pay a person or a personal UPI handle. Registered brokers collect money only through their own bank accounts.",
         (r"\b(pay|transfer|send)\b.{0,40}\b(to\s+)?(my|our\s+agent'?s?|this)\s+(upi|gpay|phonepe|paytm|account)\b",
          r"\bpay\s+(the\s+)?(joining|registration|activation|withdrawal|tax|processing)\s+fee\b",
          r"\bfee\s+to\s+withdraw\b")),
    Rule("unofficial_app", 0.6,
         "Asks you to install a trading app from a link instead of a known broker's app in the Play Store or App Store.",
         (r"\.apk\b", r"\bdownload\b.{0,30}\b(app|application)\b.{0,30}\b(link|from)\b", r"\binstall\b.{0,20}\b(this|our)\s+app\b")),
    Rule("celebrity", 0.4,
         "Uses a celebrity, fund manager or famous investor's name to sell the tip; such endorsements are often fake.",
         (r"\b(recommended|endorsed|backed)\s+by\b", r"\b(as\s+seen\s+on|featured\s+on)\s+(tv|cnbc|zee|ndtv)\b",
          r"\bmentor(ed)?\s+by\b")),
    Rule("unregistered_claim", 0.3,
         "Claims to be 'SEBI approved' or 'certified'. SEBI registers intermediaries; it does not approve tips or schemes.",
         (r"\bsebi\s+(approved|certified|authori[sz]ed\s+scheme)\b", r"\bgovt\.?\s+approved\s+(scheme|tips?)\b")),
)

_COMPILED = [(r, r.compiled()) for r in RULES]


@dataclass(frozen=True)
class RuleHit:
    rule_id: str
    weight: float
    reason: str
    evidence: str


# Words just before a match that turn it into a warning or disclaimer, e.g.
# "no one can guarantee returns" or "SEBI warns ... groups that promise guaranteed returns".
NEGATION_RE = re.compile(
    r"(\bnot\b|\bno one\b|\bnobody\b|\bcannot\b|\bcan't\b|\bnever\b|\bwarns?\b|\bagainst\b|\bbeware\b|\bavoid\b|\bsubject to\b)[^.!?]{0,60}$",
    re.IGNORECASE)


def _negated(text: str, start: int) -> bool:
    return bool(NEGATION_RE.search(text[max(0, start - 70): start]))


def match_rules(text: str) -> list[RuleHit]:
    hits: list[RuleHit] = []
    for rule, pats in _COMPILED:
        for p in pats:
            m = next((m for m in p.finditer(text) if not _negated(text, m.start())), None)
            if m:
                hits.append(RuleHit(rule.id, rule.weight, rule.reason, m.group(0)[:80]))
                break
    return hits
