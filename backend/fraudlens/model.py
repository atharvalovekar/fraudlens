"""A small text classifier (TF-IDF + logistic regression) that backs up the rules.

It is trained by scripts/train.py on real reported scam SMS, legitimate SMS and real-format
Indian bank alerts (see data/README.md). Messages are normalised first (links, numbers and dates
become tags), the same way the training data was.
"""
from __future__ import annotations

import pickle
from pathlib import Path

from .normalise import normalise
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline, FeatureUnion

MODEL_PATH = Path(__file__).resolve().parent.parent / "data" / "model.pkl"


def build_pipeline() -> Pipeline:
    feats = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, sublinear_tf=True)),
    ])
    return Pipeline([("feats", feats), ("clf", LogisticRegression(max_iter=2000, class_weight="balanced"))])


class TextModel:
    def __init__(self, pipe: Pipeline | None):
        self.pipe = pipe

    @classmethod
    def load(cls, path: Path = MODEL_PATH) -> "TextModel":
        if path.exists():
            with open(path, "rb") as f:
                return cls(pickle.load(f))
        return cls(None)

    def save(self, path: Path = MODEL_PATH) -> None:
        with open(path, "wb") as f:
            pickle.dump(self.pipe, f)

    def prob(self, text: str) -> float | None:
        if self.pipe is None:
            return None
        return float(self.pipe.predict_proba([normalise(text)])[0][1])
