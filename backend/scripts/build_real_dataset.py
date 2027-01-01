"""Build FraudLens's real-message evaluation set from two public datasets.

Scams: "Fishing for Smishing" (Agarwal, Papasavva, Suarez-Tangil, Vasek; ACM IMC 2025),
  33,869 SMS scams reported by the public, CC BY 4.0. English rows only.
  https://github.com/reportsmishing/smishing-dataset-imc25 (dataset/final_dataset_output.csv)
Legitimate: the "ham" rows of the SMS Spam Collection (Almeida, Gomez Hidalgo, Yamakami, 2011),
  CC BY 4.0 (UCI Machine Learning Repository), read from a mirror's data/sms.tsv.

The scam dataset replaced personal details with tags such as <URL> and <NAMED_ENTITY>. So that a
model cannot learn "has a tag = scam", the same anonymisation is applied to the legitimate
messages, and tags that have no counterpart (names, places, foreign ID numbers) are removed from both.

Usage: python scripts/build_real_dataset.py <final_dataset_output.csv> <sms.tsv>
Writes data/real/messages.csv with columns: id, text, label, source, scam_type, india, split
"""
from __future__ import annotations

import csv
import hashlib
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fraudlens.normalise import normalise  # noqa: E402

OUT = Path(__file__).resolve().parents[1] / "data" / "real" / "messages.csv"
KEEP_TAGS = {"<URL>", "<PHONE_NUMBER>", "<DATE_TIME>", "<EMAIL_ADDRESS>"}
TAG_RE = re.compile(r"<[A-Z_]+>")

def clean_scam(t: str) -> str:
    t = TAG_RE.sub(lambda m: f" {m.group(0)} " if m.group(0) in KEEP_TAGS else " ", t)
    return re.sub(r"\s+", " ", t).strip()


anonymise_ham = normalise


def key(t: str) -> str:
    """Near-duplicate key: letters only, lower case. Scam campaigns resend the same text."""
    return hashlib.sha1(re.sub(r"[^a-z]+", "", t.lower()).encode()).hexdigest()


def main(scam_csv: str, sms_tsv: str) -> None:
    csv.field_size_limit(10**9)
    rows, seen = [], set()
    with open(scam_csv, encoding="utf-8", errors="replace") as f:
        for r in csv.DictReader(f):
            if r["language"] != "English" or not r["text"].strip():
                continue
            t = clean_scam(r["text"])
            k = key(t)
            if len(t) < 15 or k in seen:
                continue
            seen.add(k)
            rows.append({"text": t, "label": 1, "source": "imc25_smishing", "scam_type": r["scam_type"] or "unknown",
                         "india": int(r["original_network_country"] == "IND"), "key": k})
    with open(sms_tsv, encoding="utf-8", errors="replace") as f:
        for line in f:
            lab, _, t = line.rstrip("\n").partition("\t")
            if lab != "ham":
                continue
            t = anonymise_ham(t)
            k = key(t)
            if len(t) < 15 or k in seen:
                continue
            seen.add(k)
            rows.append({"text": t, "label": 0, "source": "uci_sms_ham", "scam_type": "", "india": 0, "key": k})

    # 60% train, 20% dev (for writing and tuning rules), 20% test (touched once, at the end).
    rng = random.Random(2027)
    rng.shuffle(rows)
    for i, r in enumerate(rows):
        u = int(r["key"][:8], 16) / 0xFFFFFFFF
        r["split"] = "train" if u < 0.6 else "dev" if u < 0.8 else "test"
        r["id"] = f"m{i:05d}"
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["id", "text", "label", "source", "scam_type", "india", "split"])
        w.writeheader()
        for r in rows:
            w.writerow({k: r[k] for k in w.fieldnames})
    from collections import Counter
    print(len(rows), Counter((r["split"], r["label"]) for r in rows), "india scams:", sum(r["india"] for r in rows))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
