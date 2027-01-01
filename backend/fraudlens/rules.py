"""Language rules for scam messages: investment tips plus the SMS lures people report most.

Each rule has an id, a weight (0-1), a plain-English reason and regex patterns.
The investment rules came first. The account, KYC, delivery, prize, bill and
job rules were added in v2 after reading the train and dev splits of real
reported scams (data/real/messages.csv); the test split was not used to write them.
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
    # Skip a match when this pattern appears just before it (for example a real bank alert's
    # "Not you? Call 1800..." line, which gives the bank's own helpline, not an unknown number).
    unless_before: str = ""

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
    # ---- v2: the lures behind most reported SMS scams (banking, telecom, delivery, government, prizes) ----
    Rule("account_threat", 0.75,
         "Says your bank, UPI, SIM or other account will be blocked, suspended or closed unless you act. Banks do not close accounts by SMS link.",
         (r"\b(account|a/c|acct|card|yono|net\s?banking|sim|wallet|upi|number|profile|service)\b.{0,40}\b(will\s+be\s+|has\s+been\s+|is\s+|are\s+|been\s+|get\s+|gets\s+)?(block(ed)?|suspend(ed)?|deactivat(ed|e)|hold|locked|restricted|frozen|disabled|terminat(ed|e)|expir(ed|e|es)|disconnect(ed)?)\b",
          r"\b(account|a/c|acct|card|sim|wallet|upi|number)\b.{0,40}\b(will|shall|to|going\s+to)\s+be\s+(permanently\s+)?clos(ed|e)\b",
          r"\b(block(ed)?|suspend(ed)?|deactivat(ed|e)|locked|restricted|frozen|disabled)\b.{0,25}\b(account|a/c|card|sim|yono|wallet|number)\b")),
    Rule("kyc_update", 0.7,
         "Asks you to update KYC, PAN or Aadhaar through a link or call. Banks and telecom companies never ask for this over SMS.",
         (r"\b(update|verify|complete|re-?submit|link)\b.{0,30}\b(kyc|k\W?y\W?c|pan\s?card|pan\s?no|pan\s?number|pan|aadha?ar|e-?kyc)\b",
          r"\b(kyc|k\W?y\W?c|pan\s?card|aadha?ar)\b.{0,40}\b(update|verify|expire[ds]?|pending|suspend|block|incomplete)")),
    Rule("click_link_to_fix", 0.55,
         "Asks you to click a link to fix, confirm, claim or pay something. Real providers ask you to open their own app or website.",
         (r"\b(click|tap|visit|open|follow)\b.{0,25}\b(link|here|below|url|<url>)",
          r"\b(update|verify|confirm|login|log\s?in|sign\s?in|reactivate|unlock|claim|pay|reschedule|redeem)\b.{0,40}<url>",
          r"<url>.{0,40}\b(update|verify|confirm|login|reactivate|claim|pay now|reschedule|redeem)\b")),
    Rule("utility_disconnect", 0.75,
         "Threatens to cut your electricity, gas or phone tonight over an unpaid bill and gives a number to call. Utilities send written notices, not late-night SMS.",
         (r"\b(electricity|power|light|bijli|gas|connection)\b.{0,60}\b(disconnect(ed|ion)?|cut|cut off|discontinued)\b",
          r"\b(disconnect(ed|ion)?|cut)\b.{0,40}\b(electricity|power|connection)\b",
          r"\b(previous|last)\s+month\s+bill\b.{0,40}\b(not\s+update|not\s+paid|pending)")),
    Rule("delivery_problem", 0.6,
         "Claims a parcel could not be delivered or is held and asks you to pay or reschedule by link. Couriers do not collect fees this way.",
         (r"\b(parcel|package|shipment|delivery|courier|consignment|order)\b.{0,50}\b(failed|unsuccessful|held|on hold|pending|could\s*n.?t|unable|undeliverable|returned|suspended|rescheduled?|incomplete\s+address)\b",
          r"\b(redeliver(y)?|reschedule\s+(your\s+)?delivery|customs\s+(fee|duty|charge)|address\s+(is\s+)?(incomplete|incorrect|invalid))\b")),
    Rule("prize_or_refund", 0.65,
         "Says you won a prize, lottery, reward points or a refund you did not ask for. This is bait to collect a fee or your bank details.",
         (r"\b(you\s+(have\s+)?won|winner|lucky\s+(draw|winner|customer)|congratulations?)\b",
          r"\b(reward|bonus|loyalty)\s+points?\b.{0,50}\b(expire|expiring|redeem|worth|claim)",
          r"\b(refund|cashback|tax\s+refund|income\s+tax\s+refund)\b.{0,50}\b(approved|pending|claim|eligible|processed|waiting|click)",
          r"\b(lottery|jackpot|prize\s+money|kbc)\b")),
    Rule("fine_or_dues", 0.6,
         "Claims an unpaid fine, toll, challan or tax due, with a link to pay. Pay these only on the official government portal.",
         (r"\b(toll(?!\s*-?\s*free)|challan|e-?challan|traffic\s+(fine|violation)|parking\s+(fine|ticket)|penalty|fastag|outstanding\s+(balance|dues?|toll))\b",
          r"\b(unpaid|overdue|outstanding)\b.{0,30}\b(toll|fine|invoice|bill|tax|balance|charges?)\b")),
    Rule("job_offer", 0.6,
         "Offers easy part-time or work-from-home income per day. Task-based job scams then ask you to deposit money.",
         (r"\b(part[- ]?time|work\s+from\s+home|wfh|online\s+job|daily\s+(income|salary|pay))\b",
          r"\b(earn|salary|income)\b.{0,25}(₹|rs\.?|inr|\$)\s?[\d,]+.{0,20}\b(per|a|every|/)\s*(day|daily|hour)\b")),
    Rule("new_number_family", 0.6,
         "Pretends to be a family member on a new number and will soon ask for money.",
         (r"\b(hi|hey|hello)\s+(mum|mom|mummy|dad|papa|mama)\b", r"\b(my\s+phone\s+(broke|is\s+broken|fell)|lost\s+my\s+phone)\b.{0,60}\b(new\s+number|this\s+number)\b")),
    Rule("security_alert_link", 0.55,
         "Sends a security alert (new sign-in, suspicious payment, closing account) with a link or number to act on. Check inside your bank's own app instead.",
         (r"\b(new\s+device|unusual|suspicious|unauthori[sz]ed)\b.{0,60}(<url>|\bvisit\b|\bclick\b|\bcall\b)",
          r"\b(avoid|prevent)\b.{0,20}\b(account|card)?\s*(closing|closure|suspension|deactivation)\b")),
    Rule("parcel_waiting_link", 0.5,
         "Says a package is waiting or arrived and sends a tracking link. Fake tracking links are one of the most reported SMS scams.",
         (r"\b(package|parcel|shipment|item)\b.{0,60}\b(waiting|arrived|at\s+our\s+(depot|warehouse)|cannot\s+be\s+(shipped|delivered))\b",)),
    Rule("otp_or_pin_request", 0.8,
         "Asks you to share an OTP, PIN, CVV or password. No bank, app or officer will ever ask for these.",
         (r"\b(share|send|tell|provide|give|forward)\b.{0,25}\b(otp|one[- ]time\s+password|pin|cvv|password|upi\s+pin)\b",)),
    Rule("call_this_number", 0.35,
         "Tells you to call or message an unknown number to sort out a problem.",
         (r"\b(call|contact|whatsapp|sms)\b(?!\s*['\"]?block)(?![^.]{0,12}\bblock\b).{0,25}(<phone_number>|\+?\d[\d -]{8,}\d)",),
         unless_before=r"(not\s+(you|u)\b|wasn'?t\s+you|did\s+not\s+authori[sz]e|toll\s*-?\s*free|\bblock\b)"),
    Rule("time_pressure", 0.2,
         "Sets a deadline of hours or 'immediately', to stop you from checking.",
         (r"\bwithin\s+\d+\s*(hrs?|hours?)\b", r"\b(immediately|urgently)\b.{0,40}\b(update|verify|call|pay|click|block|suspend)")),
)

_COMPILED = [(r, r.compiled(), re.compile(r.unless_before + r"[^.!]{0,40}$", re.IGNORECASE) if r.unless_before else None)
             for r in RULES]


@dataclass(frozen=True)
class RuleHit:
    rule_id: str
    weight: float
    reason: str
    evidence: str


# Words just before a match that turn it into a warning or disclaimer, e.g.
# "no one can guarantee returns" or "SEBI warns ... groups that promise guaranteed returns".
NEGATION_RE = re.compile(
    r"(\bnot\b(?!\s+(you|u|me)\b)(?<!\bif not)|\bno one\b|\bnobody\b|\bcannot\b|\bcan't\b|\bnever\b|\bwarns?\b|\bagainst\b|\bbeware\b|\bavoid\b|\bsubject to\b)[^.!?]{0,60}$",
    re.IGNORECASE)


def _negated(text: str, start: int) -> bool:
    return bool(NEGATION_RE.search(text[max(0, start - 70): start]))


def match_rules(text: str) -> list[RuleHit]:
    hits: list[RuleHit] = []
    for rule, pats, unless in _COMPILED:
        for p in pats:
            m = next((m for m in p.finditer(text) if not _negated(text, m.start())
                      and not (unless and unless.search(text[max(0, m.start() - 60): m.start()]))), None)
            if m:
                hits.append(RuleHit(rule.id, rule.weight, rule.reason, m.group(0)[:80]))
                break
    return hits
