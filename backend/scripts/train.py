"""Train the text model and report honest metrics.

Split: leave-one-template-out style. All rows from 30% of templates go to the
test set, so the model is scored on wordings it never saw. Results describe
separation on synthetic data only.
"""
from __future__ import annotations

import csv
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sklearn.metrics import precision_recall_fscore_support  # noqa: E402

from fraudlens.model import TextModel, build_pipeline  # noqa: E402
from fraudlens.registry import Registry  # noqa: E402
from fraudlens.scoring import Analyzer  # noqa: E402

DATA = Path(__file__).resolve().parents[1] / "data"


def main() -> None:
    rows = list(csv.DictReader(open(DATA / "synthetic_messages.csv", encoding="utf-8")))
    templates = sorted({r["template"] for r in rows})
    rng = random.Random(7)
    # hold out ~30% of templates, stratified by label
    test_t = set()
    for lab in ("0", "1"):
        ts = sorted({r["template"] for r in rows if r["label"] == lab})
        rng.shuffle(ts)
        test_t |= set(ts[: max(1, round(0.3 * len(ts)))])
    train = [r for r in rows if r["template"] not in test_t]
    test = [r for r in rows if r["template"] in test_t]

    pipe = build_pipeline().fit([r["text"] for r in train], [int(r["label"]) for r in train])
    model = TextModel(pipe)
    y = [int(r["label"]) for r in test]

    def prf(pred):
        p, rc, f, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
        return {"precision": round(p, 3), "recall": round(rc, 3), "f1": round(f, 3)}

    reg = Registry.from_csv()
    results = {
        "train_rows": len(train), "test_rows": len(test), "templates_total": len(templates), "templates_held_out": len(test_t),
        "model_only": prf([int(model.prob(r["text"]) >= 0.5) for r in test]),
        "rules_only": prf([int(Analyzer(reg, TextModel(None)).analyze(r["text"]).score >= 30) for r in test]),
        "combined": prf([int(Analyzer(reg, model).analyze(r["text"]).score >= 30) for r in test]),
        "note": "Synthetic data, held-out templates. Not a measure of real-world accuracy.",
    }
    # final model trained on everything
    TextModel(build_pipeline().fit([r["text"] for r in rows], [int(r["label"]) for r in rows])).save()
    (DATA / "metrics.json").write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
