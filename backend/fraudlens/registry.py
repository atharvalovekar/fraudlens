"""Match names in a message against SEBI's public register of intermediaries.

SEBI publishes downloadable lists of registered investment advisers, research
analysts, stock brokers and others. Download the CSV/XLS from SEBI's site and
load it with scripts/load_registry.py; the repo ships only a tiny FICTIONAL
sample so the tests run offline.
"""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path

from rapidfuzz import fuzz, process

DATA = Path(__file__).resolve().parent.parent / "data"
REG_NO_RE = re.compile(r"\b(IN[AHZ]\d{9})\b")  # INA = adviser, INH = research analyst, INZ = broker


@dataclass(frozen=True)
class Entity:
    name: str
    reg_no: str
    category: str


@dataclass(frozen=True)
class RegistryFinding:
    query: str
    match: Entity | None
    score: float
    note: str


class Registry:
    def __init__(self, entities: list[Entity]):
        self.entities = entities
        self.by_reg = {e.reg_no.upper(): e for e in entities}
        self._names = [e.name.lower() for e in entities]

    @classmethod
    def from_csv(cls, path: Path | None = None) -> "Registry":
        path = path or (DATA / "registry.csv" if (DATA / "registry.csv").exists() else DATA / "registry_sample.csv")
        with open(path, newline="", encoding="utf-8") as f:
            rows = [Entity(r["name"].strip(), r["reg_no"].strip(), r["category"].strip()) for r in csv.DictReader(f)]
        return cls(rows)

    def check_reg_numbers(self, text: str) -> list[RegistryFinding]:
        out = []
        for reg in REG_NO_RE.findall(text.upper()):
            e = self.by_reg.get(reg)
            if e:
                out.append(RegistryFinding(reg, e, 100.0,
                    f"{reg} is on the register as {e.name} ({e.category}). Check that the person messaging you really is {e.name}: scammers copy real numbers."))
            else:
                out.append(RegistryFinding(reg, None, 0.0,
                    f"{reg} is not on the loaded register. It may be fake or the register may be out of date."))
        return out

    def lookup_name(self, name: str, min_score: float = 88.0) -> RegistryFinding:
        if not self._names:
            return RegistryFinding(name, None, 0.0, "Register is empty.")
        best = process.extractOne(name.lower(), self._names, scorer=fuzz.token_sort_ratio)
        if best and best[1] >= min_score:
            e = self.entities[best[2]]
            return RegistryFinding(name, e, float(best[1]), f"Closest registered name: {e.name} ({e.reg_no}, {e.category}).")
        return RegistryFinding(name, None, float(best[1]) if best else 0.0,
                               f"'{name}' is not on the loaded SEBI register.")
