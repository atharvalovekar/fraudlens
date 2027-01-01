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
    assert scam.level == "high" and scam.score >= 70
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


# ---- v2: SMS lures seen in real reported scams -------------------------------------------

full = Analyzer(Registry.from_csv(), TextModel.load())


def test_v2_rules_cover_common_indian_lures():
    assert "kyc_update" in ids("Dear SBI user your YONO account will be blocked today. Update your PAN card now <URL>")
    assert "utility_disconnect" in ids("Dear consumer your electricity power will be disconnected tonight. Call officer <PHONE_NUMBER>")
    assert "delivery_problem" in ids("India Post: your parcel could not be delivered due to incomplete address. Update here <URL>")
    assert "new_number_family" in ids("Hi Mum, I dropped my phone, this is my new number, can you text me on WhatsApp")


def test_real_bank_alerts_are_not_flagged():
    for alert in [
        "Sent Rs.250.00 From HDFC Bank A/C *1234 To SHARMA TEA STALL On 08/12/26 Ref 634212345601 Not You? Call 18002586161/SMS BLOCK UPI to 7308080808",
        "Rs.500 debited from A/c XX1234 to VPA rahul@okaxis on 01-01-24. UPI Ref:303418985561",
        "Refund of INR 350.00 has been credited to your ICICI Bank A/c XX3029 from ZOMATO.",
    ]:
        assert rules_only.analyze(alert).level == "low", alert


def test_copied_alert_with_a_link_is_not_treated_as_a_bank_alert():
    v = rules_only.analyze("Rs.9,999 debited from A/c XX1234. If not you, click <URL> to cancel and update KYC")
    assert v.level != "low"
    assert not any("routine bank transaction alert" in r for r in v.reassurances)


def test_ordinary_upi_handle_only_warned_when_asked_to_pay():
    paid = rules_only.analyze("Paid Rs.420.50 to zomato@paytm from A/c XX1234 on 12-07-26.")
    asked = rules_only.analyze("Pay Rs 499 registration fee to jobdesk22@ybl to confirm your work from home job")
    assert not any(r.kind == "upi_handle" for r in paid.reasons)
    assert any(r.kind == "upi_handle" for r in asked.reasons)


def test_full_model_on_typical_messages():
    assert full.analyze("Dear customer your SBI account will be blocked today, update PAN immediately <URL>").level == "high"
    assert full.analyze("Sorry I'll call later, in a meeting").level == "low"


def test_metrics_file_comes_from_real_test_split():
    import json
    from pathlib import Path
    m = json.loads((Path(__file__).resolve().parents[1] / "data" / "metrics.json").read_text())
    assert m["data"]["test"]["scam"] > 2000 and m["test"]["combined"]["recall"] > 0.85
    assert m["test"]["combined"]["false_positive_rate"] <= 0.02
