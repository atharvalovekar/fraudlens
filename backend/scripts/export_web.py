"""Export the trained model, rules and lists for the browser version in web/.

The browser version (web/fraudlens.js) runs the same rules and the same model with no server.
parity.json holds the test split and the Python scores, so the Node test can check that the
browser version gives the same score on every message.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fraudlens import normalise, rules, scoring, upi, urls  # noqa: E402
from fraudlens.model import TextModel  # noqa: E402
from fraudlens.registry import Registry, REG_NO_RE  # noqa: E402
from fraudlens.scoring import Analyzer  # noqa: E402

BACK = Path(__file__).resolve().parents[1]
OUT = BACK.parent / "web" / "data"


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    pipe = TextModel.load().pipe
    parts = []
    for name, vec in pipe.named_steps["feats"].transformer_list:
        vocab = [None] * len(vec.vocabulary_)
        for term, i in vec.vocabulary_.items():
            vocab[i] = term
        parts.append({"name": name, "analyzer": vec.analyzer, "ngram_range": list(vec.ngram_range),
                      "vocab": vocab, "idf": [round(float(x), 6) for x in vec.idf_]})
    clf = pipe.named_steps["clf"]
    model = {"parts": parts, "coef": [round(float(x), 6) for x in clf.coef_[0]], "intercept": float(clf.intercept_[0])}
    (OUT / "model.json").write_text(json.dumps(model, ensure_ascii=False, separators=(",", ":")))

    reg = Registry.from_csv()
    config = {
        "rules": [{"id": r.id, "weight": r.weight, "reason": r.reason, "patterns": list(r.patterns),
                   "unless_before": r.unless_before} for r in rules.RULES],
        "negation": rules.NEGATION_RE.pattern,
        "investment_rules": sorted(scoring.INVESTMENT_RULES),
        "pay_ask": scoring.PAY_ASK_RE.pattern,
        "alert": {"mask": scoring.ALERT_MASK_RE.pattern, "verb": scoring.ALERT_VERB_RE.pattern,
                  "ask": scoring.ALERT_ASK_RE.pattern, "note": scoring.ALERT_NOTE, "cap": scoring.ALERT_CAP},
        "flag_at": scoring.FLAG_AT, "high_at": scoring.HIGH_AT, "model_weight": 0.6,
        "sebi_note": scoring.SEBI_CHECK_NOTE,
        "urls": {"url_re": urls.URL_RE.pattern, "shorteners": sorted(urls.SHORTENERS), "risky_tlds": sorted(urls.RISKY_TLDS),
                 "chat_hosts": sorted(urls.CHAT_HOSTS), "brands": urls.known_domains()},
        "upi_re": upi.UPI_RE.pattern,
        "normalise": [[normalise.EMAIL_RE.pattern, " <EMAIL_ADDRESS> ", ""], [normalise.URL_RE.pattern, " <URL> ", "i"],
                      [normalise.PHONE_RE.pattern, " <PHONE_NUMBER> ", ""], [normalise.TIME_RE.pattern, " <DATE_TIME> ", "i"]],
        "reg_no_re": REG_NO_RE.pattern,
        "registry": [e.__dict__ for e in reg.entities],
    }
    (OUT / "config.json").write_text(json.dumps(config, ensure_ascii=False, indent=1))

    rows = [r for r in csv.DictReader(open(BACK / "data" / "real" / "messages.csv", encoding="utf-8")) if r["split"] == "test"]
    alerts = list(csv.DictReader(open(BACK / "data" / "real" / "indian_alerts.csv", encoding="utf-8")))
    an = Analyzer(reg, TextModel.load())
    parity = []
    for t in [r["text"] for r in rows] + [a["text"] for a in alerts] + [a["raw"] for a in alerts]:
        v = an.analyze(t)
        parity.append({"text": t, "score": v.score, "level": v.level, "reasons": sorted(r.kind for r in v.reasons)})
    (OUT / "metrics.json").write_text((BACK / "data" / "metrics.json").read_text())
    (BACK.parent / "web" / "test").mkdir(exist_ok=True)
    (BACK.parent / "web" / "test" / "parity.json").write_text(json.dumps(parity, ensure_ascii=False))
    print(f"model features: {sum(len(p['vocab']) for p in parts)}, parity messages: {len(parity)}")


if __name__ == "__main__":
    main()
