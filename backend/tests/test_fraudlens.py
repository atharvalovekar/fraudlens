from fastapi.testclient import TestClient

from fraudlens.api import app
from fraudlens.model import TextModel
from fraudlens.registry import Registry
from fraudlens.rules import match_rules
from fraudlens.scoring import Analyzer
from fraudlens.upi import check_handle, find_upi_handles
from fraudlens.urls import check_url

rules_only = Analyzer(Registry.from_csv(), TextModel(None))


def ids(text):
    return {h.rule_id for h in match_rules(text)}


def test_guarantee_flagged():
    assert "guaranteed_return" in ids("Guaranteed 5% return every week, join now")


def test_disclaimer_not_flagged():
    assert "guaranteed_return" not in ids("No one can guarantee returns in the stock market.")
    assert "guaranteed_return" not in ids("SEBI warns against groups that promise guaranteed returns.")


def test_unrealistic_rate_and_money_multiplier():
    assert "unrealistic_rate" in ids("earn 3% per day on our app")
    assert "unrealistic_rate" in ids("₹10,000 can become ₹1 lakh in 60 days")


def test_upi_formats():
    assert find_upi_handles("pay to rahul99@ybl now") == ["rahul99@ybl"]
    assert find_upi_handles("mail me at a.b@gmail.com") == []
    assert check_handle("clientfunds.brk@validhdfc").looks_registered_format
    assert not check_handle("rahul99@ybl").looks_registered_format


def test_lookalike_domain():
    f = check_url("https://zerodhaa-pro.com/login")
    assert any(x.startswith("lookalike_of:zerodha") for x in f.flags)
    assert check_url("https://zerodha.com").flags == ("known_broker_domain",)
    assert "apk_download" in check_url("insti-trade.site/app.apk").flags


def test_registration_numbers():
    reg = Registry.from_csv()
    found = reg.check_reg_numbers("Registered adviser INA000000001")
    assert found[0].match is not None
    missing = reg.check_reg_numbers("SEBI reg INA999999999")
    assert missing[0].match is None


def test_scam_scores_high_and_legit_low():
    scam = rules_only.analyze("Operator call: RVNL upper circuit confirmed. Pay ₹4,999 to my UPI rahul.k99@ybl, only 5 seats left")
    legit = rules_only.analyze("Your SIP of ₹5,000 is due on the 5th. Mutual fund investments are subject to market risks.")
    assert scam.level == "high" and scam.score >= 60
    assert legit.level == "low"
    assert scam.next_steps and "1930" in " ".join(scam.next_steps)


def test_api_roundtrip():
    c = TestClient(app)
    assert c.get("/api/health").json()["ok"]
    r = c.post("/api/check", json={"text": "Guaranteed 10% daily returns, join t.me/alphavip", "claimed_name": "Alpha Traders"})
    assert r.status_code == 200
    body = r.json()
    assert body["level"] in {"medium", "high"}
    assert any(x["kind"] == "unregistered_entity" for x in body["reasons"])
    assert c.post("/api/check", json={"text": ""}).status_code == 422
