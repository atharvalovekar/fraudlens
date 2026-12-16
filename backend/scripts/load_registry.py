"""Build data/registry.csv from SEBI's downloadable intermediary lists.

Usage: python scripts/load_registry.py <file1.csv|xlsx> [file2 ...]
Download the lists yourself from SEBI's website ("Recognised intermediaries").
Column names vary between lists, so this script looks for the first column
that contains 'name' and the first that contains 'registration'.
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "data" / "registry.csv"


def rows_from(path: Path):
    if path.suffix.lower() in {".xlsx", ".xls"}:
        import pandas as pd  # optional dependency, only for Excel files
        df = pd.read_excel(path)
        recs = df.to_dict("records")
    else:
        recs = list(csv.DictReader(open(path, encoding="utf-8-sig")))
    if not recs:
        return []
    keys = list(recs[0].keys())
    name_k = next(k for k in keys if "name" in str(k).lower())
    reg_k = next(k for k in keys if "registration" in str(k).lower() or "reg" == str(k).lower()[:3])
    cat = path.stem.replace("_", " ").title()
    return [{"name": str(r[name_k]).strip(), "reg_no": str(r[reg_k]).strip().upper(), "category": cat} for r in recs if r.get(name_k)]


def main(files: list[str]) -> None:
    out = []
    for f in files:
        out += rows_from(Path(f))
    with open(OUT, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["name", "reg_no", "category"])
        w.writeheader(); w.writerows(out)
    print(f"wrote {len(out)} entities to {OUT}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])
