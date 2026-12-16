"""Generate a labelled, fully synthetic set of investment messages.

Scam templates are written from the patterns described in public advisories
(SEBI, I4C, RBI). Legit templates include hard negatives that mention
returns, risk or SEBI in an honest way. Each row carries its template id so
train.py can split by template and avoid testing on memorised wording.
"""
from __future__ import annotations

import csv
import random
import sys
from pathlib import Path

R = random.Random(42)
STOCKS = ["Tata Motors", "Adani Ports", "IRFC", "Suzlon", "Yes Bank", "RVNL", "Zomato", "HAL", "BEL", "IREDA", "Paytm", "Vodafone Idea"]
NAMES = ["Rahul", "Priya", "Vikram Sir", "Neha Ma'am", "Arjun", "Team Alpha", "Mentor Desk", "Rohit"]
PCTS = ["3%", "5%", "8%", "10%", "12%", "20%"]
MPCTS = ["20%", "30%", "40%", "50%"]
GROUPS = ["VIP Stock Club", "Alpha Traders", "Smart Money Circle", "Bull Run Premium", "Nifty Kings"]
APPS = ["StockPro", "TradeMax", "InstiTrade", "AlphaX Pro", "BullMarket Elite"]
FAKE_DOMAINS = ["zerodhaa-pro.com", "gr0ww-invest.in", "upstox-vip.xyz", "angel0ne-trade.top", "insti-trade.site", "alpha-x.online"]
SHORT = ["bit.ly/3xYz", "tinyurl.com/stkvip", "rb.gy/a1b2"]
PHANDLES = ["rahul.k99@ybl", "priya2000@okaxis", "wealthdesk01@paytm", "alphatrade@ibl", "invest.help@okhdfcbank"]
REAL = ["zerodha.com", "groww.in", "upstox.com", "nseindia.com"]
VALID = ["clientfunds.brk@validhdfc", "collections.brk@validicici", "mfcollect.mf@validsbi"]

SCAM = {
    "s_guarantee": ["Guaranteed {p} return every week on {s}. Join our {g} today, only {n} seats left!",
                    "{s} will give assured profit of {p} daily. Zero risk, 100% safe. DM {nm}.",
                    "Fixed returns of {mp} per month with our managed account. No loss guaranteed."],
    "s_insider": ["Operator call: {s} upper circuit confirmed tomorrow. Insider tip from our research desk, join {link}",
                  "Jackpot stock alert! {s} multibagger confirmed. Premium members only, pay ₹4,999 to {ph}",
                  "Our team has insider info on {s}. Buy before 10 AM. Join private Telegram group {tg}"],
    "s_app": ["Get institutional account access with guaranteed IPO allotment. Download {app} from {fd}/app.apk",
              "Trade OTC shares at 30% discount on {app}. Install our app from {short}",
              "Block deal discount on {s} for our members. Register on {fd} and deposit to start"],
    "s_fee": ["Your profit of ₹{amt} is ready. Pay the withdrawal fee of ₹{fee} to {ph} to release funds.",
              "To activate your trading account pay registration fee to my UPI {ph} today only.",
              "Congratulations, you qualified for the {g}. Transfer ₹{fee} joining fee to {ph}. Offer ends tonight."],
    "s_celeb": ["Recommended by famous fund manager on CNBC: double your money in 3 months with {app}. Join {tg}",
                "Mentored by top investors, our students earn {p} a day. Limited seats, act now: {link}",
                "As seen on TV, the secret {s} strategy. SEBI approved scheme. Call {nm} now"],
    "s_soft": ["Hi, I'm {nm} from {g}. We share free tips daily, last month members made {mp}. Want the link? {tg}",
               "Good morning! Our analyst picks have beaten the market 9 times in a row. Add me on WhatsApp for today's stock: {link}",
               "Sir, small investment ₹10,000 can become ₹1 lakh in 60 days. Many people already joined. Shall I add you?"],
}
LEGIT = {
    "l_broker": ["Your order for {q} shares of {s} is executed. Check your contract note on {real}.",
                 "Funds of ₹{amt} added to your trading account. Pay only via your registered bank account or UPI handle {vh}.",
                 "Reminder: complete your annual KYC update on {real} to keep your account active."],
    "l_mf": ["Your SIP of ₹{fee} in a flexi-cap fund is due on the 5th. Mutual fund investments are subject to market risks, read all scheme related documents carefully.",
             "Your mutual fund statement is ready. Past performance may not be sustained in future.",
             "NAV for your fund as of today is updated. Returns are not guaranteed."],
    "l_edu": ["Reminder from your investing course: no one can guarantee returns in the stock market. Diversify and invest for the long term.",
              "SEBI warns investors against WhatsApp and Telegram groups that promise guaranteed returns. Always verify registration on SEBI's site.",
              "Learn how to read a company's annual report before buying shares of {s}."],
    "l_news": ["{s} shares rose {p} today after quarterly results beat estimates, reports said.",
               "Nifty closed higher today led by banking stocks; {s} was the top loser.",
               "{s} announced a dividend of ₹{q} per share; record date is next Friday."],
    "l_social": ["Hey {nm}, are we still meeting for lunch on Saturday? I'll bring the notes on {s}.",
                 "I started a SIP in an index fund this month, slow and steady. What are you investing in?",
                 "Thanks for the referral, I opened my account on {real} and finished e-KYC."],
    "l_adviser": ["As a SEBI-registered investment adviser (reg. no. INA000000001), I charge a flat advisory fee. Payments only via {vh}. Investments carry market risk.",
                  "Your financial plan review is scheduled for Monday. Please bring your last 3 months' statements.",
                  "Quarterly portfolio review: your equity allocation is above target; we suggest rebalancing. Not a guarantee of future returns."],
}


def fill(t: str) -> str:
    return t.format(p=R.choice(PCTS), mp=R.choice(MPCTS), s=R.choice(STOCKS), g=R.choice(GROUPS), n=R.randint(3, 15),
                    nm=R.choice(NAMES), link=R.choice(SHORT + ["t.me/" + R.choice(GROUPS).replace(" ", "")]),
                    tg="t.me/" + R.choice(GROUPS).replace(" ", "").lower(), ph=R.choice(PHANDLES), app=R.choice(APPS),
                    fd=R.choice(FAKE_DOMAINS), short=R.choice(SHORT), amt=f"{R.randint(5, 500) * 1000:,}",
                    fee=f"{R.randint(1, 50) * 500:,}", real=R.choice(REAL), vh=R.choice(VALID), q=R.randint(1, 200))


def noise(t: str) -> str:
    if R.random() < 0.3:
        t = t.lower()
    if R.random() < 0.2:
        t = t.replace(" you", " u").replace("your", "ur")
    if R.random() < 0.2:
        t += R.choice([" 🚀", " 💰💰", " 📈", " 🙏"])
    return t


def main(out: str, per_template: int = 40) -> None:
    rows = []
    for label, groups in ((1, SCAM), (0, LEGIT)):
        for gid, temps in groups.items():
            for ti, t in enumerate(temps):
                for _ in range(per_template):
                    rows.append({"text": noise(fill(t)), "label": label, "family": gid, "template": f"{gid}_{ti}"})
    R.shuffle(rows)
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["text", "label", "family", "template"])
        w.writeheader(); w.writerows(rows)
    print(f"wrote {len(rows)} synthetic rows to {out}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().parents[1] / "data" / "synthetic_messages.csv"))
