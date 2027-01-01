"""Train the text model on real reported scams and score FraudLens on messages it never saw.

Data: data/real/messages.csv, built by scripts/build_real_dataset.py from two public datasets
(reported SMS scams from ACM IMC 2025, and legitimate SMS from the SMS Spam Collection).
Near-duplicates share a split, so a resent scam campaign cannot sit in both train and test.

- train (60%): fits the model.
- dev (20%): used to write the v2 rules and to pick the score threshold.
- test (20%): scored once, here, for the numbers in the README.

Legitimate Indian bank alerts: the SMS Spam Collection has none, so a model trained on it alone
flags nearly every real bank alert. data/real/indian_alerts.csv holds 88 legitimate alerts in real
bank formats, taken from the test fixtures of four open-source SMS parser projects (MIT or Apache-2.0).
They are added to training with extra weight. Their false-alarm rate is measured leave-one-project-out:
alerts from each project are scored by a model that never saw that project's alerts.

The saved model is fitted on train + dev + all alerts. Test rows are never used for fitting.
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fraudlens.model import TextModel, build_pipeline  # noqa: E402
from fraudlens.registry import Registry  # noqa: E402
from fraudlens.scoring import Analyzer  # noqa: E402

DATA = Path(__file__).resolve().parents[1] / "data"
ALERT_WEIGHT = 10.0  # chosen on dev and leave-one-project-out alerts, not on test
MAX_DEV_FPR = 0.01  # the threshold must keep false alarms on legitimate messages at or under 1% on dev


def metrics(rows, scores, threshold):
    tp = fp = fn = tn = 0
    hit, n_type, india = Counter(), Counter(), [0, 0]
    for r, s in zip(rows, scores):
        y, p = r["label"] == "1", s >= threshold
        if y:
            tp += p; fn += not p
            n_type[r["scam_type"]] += 1; hit[r["scam_type"]] += p
            if r["india"] == "1":
                india[0] += p; india[1] += 1
        else:
            fp += p; tn += not p
    prec = tp / max(1, tp + fp); rec = tp / max(1, tp + fn)
    return {
        "precision": round(prec, 3), "recall": round(rec, 3),
        "f1": round(2 * prec * rec / max(1e-9, prec + rec), 3),
        "false_positive_rate": round(fp / max(1, fp + tn), 4),
        "india_recall": round(india[0] / max(1, india[1]), 3), "india_scams": india[1],
        "recall_by_type": {k: round(hit[k] / n_type[k], 3) for k in sorted(n_type) if n_type[k] >= 20},
        "counts": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
    }


def fit(texts, labels, alert_texts):
    pipe = build_pipeline()
    pipe.fit(texts + alert_texts, labels + [0] * len(alert_texts),
             clf__sample_weight=[1.0] * len(texts) + [ALERT_WEIGHT] * len(alert_texts))
    return TextModel(pipe)


def main() -> None:
    rows = list(csv.DictReader(open(DATA / "real" / "messages.csv", encoding="utf-8")))
    split = {s: [r for r in rows if r["split"] == s] for s in ("train", "dev", "test")}
    X = lambda rs: [r["text"] for r in rs]  # noqa: E731
    Y = lambda rs: [int(r["label"]) for r in rs]  # noqa: E731

    alerts = list(csv.DictReader(open(DATA / "real" / "indian_alerts.csv", encoding="utf-8")))
    A = lambda rs: [a["text"] for a in rs]  # noqa: E731
    model = fit(X(split["train"]), Y(split["train"]), A(alerts))
    reg = Registry.from_csv()
    rules_an, comb_an = Analyzer(reg, TextModel(None)), Analyzer(reg, model)

    # Pick the threshold on dev: best F1 with a dev false-alarm rate of 1% or less.
    dev_scores = [comb_an.analyze(t).score for t in X(split["dev"])]
    best = None
    for th in range(20, 96, 5):
        m = metrics(split["dev"], dev_scores, th)
        if m["false_positive_rate"] <= MAX_DEV_FPR and (best is None or m["f1"] > best[1]["f1"]):
            best = (th, m)
    threshold = best[0]

    # Bank alerts, leave one source project out.
    alert_flags = 0
    for repo in sorted({a["source_repo"] for a in alerts}):
        held = [a for a in alerts if a["source_repo"] == repo]
        an = Analyzer(reg, fit(X(split["train"]), Y(split["train"]), A([a for a in alerts if a["source_repo"] != repo])))
        alert_flags += sum(an.analyze(t).score >= threshold for t in A(held))
    no_alert_an = Analyzer(reg, fit(X(split["train"]), Y(split["train"]), []))
    no_alert_flags = sum(no_alert_an.analyze(t).score >= threshold for t in A(alerts))

    test = split["test"]
    results = {
        "data": {s: dict(Counter("scam" if r["label"] == "1" else "legit" for r in split[s])) for s in split},
        "threshold": threshold,
        "test": {
            "rules_only": metrics(test, [rules_an.analyze(t).score for t in X(test)], 30),
            "model_only": metrics(test, [round(100 * model.prob(t)) for t in X(test)], 50),
            "combined": metrics(test, [comb_an.analyze(t).score for t in X(test)], threshold),
        },
        "dev_combined_at_threshold": best[1],
        "indian_bank_alerts": {
            "messages": len(alerts),
            "flagged_leave_one_project_out": alert_flags,
            "false_alarm_rate": round(alert_flags / len(alerts), 3),
            "flagged_if_model_never_saw_alerts": no_alert_flags,
            "note": "The bank-alert check in scoring.py was written while reading these 88 alerts, so this rate is optimistic.",
        },
        "note": "Legitimate messages come from a 2011 UK/Singapore SMS corpus, so false alarms on Indian bank and delivery alerts are not measured here.",
    }
    base = DATA / "real" / "baseline_v1.json"
    if base.exists():
        results["v1_baseline_on_same_test"] = json.loads(base.read_text())

    fit(X(split["train"] + split["dev"]), Y(split["train"] + split["dev"]), A(alerts)).save()
    (DATA / "metrics.json").write_text(json.dumps(results, indent=2) + "\n")
    (DATA / "threshold.json").write_text(json.dumps({"threshold": threshold}) + "\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
