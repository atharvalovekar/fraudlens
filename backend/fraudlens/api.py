from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .scoring import Analyzer

app = FastAPI(title="FraudLens", version=__version__)
_analyzer = Analyzer()
FRONTEND = Path(__file__).resolve().parents[2] / "frontend"


class CheckIn(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000, description="The tip, ad, message, link or UPI handle to check")
    claimed_name: str | None = Field(None, max_length=200, description="Name of the adviser or firm they claim to be")


class NameIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=200)


@app.get("/api/health")
def health() -> dict:
    return {"ok": True, "version": __version__, "register_entities": len(_analyzer.registry.entities),
            "model_loaded": _analyzer.model.pipe is not None}


@app.post("/api/check")
def check(body: CheckIn) -> dict:
    return _analyzer.analyze(body.text, body.claimed_name).to_dict()


@app.post("/api/registry/lookup")
def lookup(body: NameIn) -> dict:
    f = _analyzer.registry.lookup_name(body.name)
    return {"query": f.query, "found": f.match is not None, "score": f.score, "note": f.note,
            "entity": None if f.match is None else f.match.__dict__}


if FRONTEND.exists():
    app.mount("/static", StaticFiles(directory=FRONTEND), name="static")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(FRONTEND / "index.html")
